// Two devices that know only a hub, each in its own network: one shares a
// file, the other fetches it, first through the hub, then over a direct lane
// if there is a way (lib/src/services/reticulum/direct_lanes.dart).
//
//   dart run tool/direct_bench.dart share <name> <MiB> [hub] [seconds]
//   dart run tool/direct_bench.dart fetch <name> <MiB> [hub]
//   dart run tool/direct_bench.dart hub          a hub of its own on 4242
//
// tool/direct_bench_nat.sh puts the two behind routers of their own.
//
// The file and the sharer's identity follow from <name> (a bench identity,
// nobody's), so the two need no other word between them.
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:reticulum/reticulum.dart';

final _t = Stopwatch()..start();
void say(String m) => stdout.writeln('${(_t.elapsedMilliseconds / 1000).toStringAsFixed(1).padLeft(7)} $m');

Uint8List _sha(List<int> b) => Uint8List.fromList(crypto.sha256.convert(b).bytes);

/// Its bytes are made as they are asked for: nothing is kept.
class _Made implements LaterFileSource, RangedFileSource {
  _Made(this.name, this.size);
  final String name;
  final int size;
  static const int piece = 1 << 20;

  Uint8List pieceAt(int i) {
    final b = Uint8List(piece), w = Uint32List.sublistView(b);
    var x = ByteData.sublistView(_sha(utf8.encode('$name $i'))).getUint32(0) | 1;
    for (var k = 0; k < w.length; k++) {
      x ^= x << 13 & 0xFFFFFFFF;
      x ^= x >> 17;
      x ^= x << 5 & 0xFFFFFFFF;
      w[k] = x;
    }
    return b;
  }

  Uint8List get id => _sha(utf8.encode('$name $size'));
  @override
  Uint8List? read(Uint8List h) => null;
  @override
  Future<Uint8List?> readLater(Uint8List h, int from) async => null;
  @override
  Uint8List? readRange(Uint8List h, int off, int len) {
    final i = off ~/ piece, o = off % piece;
    return Uint8List.sublistView(pieceAt(i), o, o + len);
  }

  @override
  PieceMask? pieceMask(Uint8List h, int ps) => PieceMask.full(size, ps);
  @override
  Future<Uint8List?> readRangeAsync(Uint8List h, int off, int len) async =>
      readRange(h, off, len);
  @override
  Future<PieceMask?> pieceMaskAsync(Uint8List h, int ps) async => pieceMask(h, ps);
}

Future<void> main(List<String> a) async {
  if (a[0] == 'hub') {
    final hub = RnsTransport()..transportId = (await RnsIdentity.generate()).hash;
    final srv = RnsTcpServerInterface(
        port: 4242,
        transport: hub,
        onPacket: (raw, via) {
          final p = RnsPacket.parse(raw);
          if (p != null) unawaited(hub.ingest(p, via));
        });
    await srv.bind();
    say('a hub on 4242');
    return;
  }
  final share = a[0] == 'share', name = a[1], mb = int.parse(a[2]);
  final hub = (a.length > 3 ? a[3] : 'hub1.xprs.dev:4242').split(':');
  final file = _Made(name, mb << 20);
  final sharer = await RnsIdentity.fromPrivateKey(Uint8List.fromList(
      [..._sha(utf8.encode('$name x')), ..._sha(utf8.encode('$name e'))]));
  final me = share ? sharer : await RnsIdentity.generate();
  final t = await RnsTransportClient.spawn();
  late final FileTransferNode node;
  Future<void> hear(Uint8List raw, String via) async {
    final p = RnsPacket.parse(raw);
    if (p == null) return;
    if (p.packetType == RnsPacketType.linkRequest) {
      t.noteLinkIface(RnsLink.linkIdFromRequest(p), via);
    }
    if (p.destType == RnsDestType.link) t.noteLinkIface(p.destHash, via);
    if (await node.handlePacket(p, arrivalHwMtu: t.hwMtuForVia(via))) return;
    t.ingestRaw(raw, via);
  }

  node = FileTransferNode(identity: me, source: file, send: t.sendLinkAware);
  node.plane = await FilePlane.spawn(FilePlaneHost(
      identity: me,
      transport: t,
      source: file,
      quota: node.serveQuota,
      direct: true,
      stun: ['${hub[0]}:3478'],
      requestPath: (h) => t.requestPath(h, force: true),
      onPacket: hear,
      log: (m) {
        if (m.startsWith('direct')) say(m);
      }));
  final tcp = RnsTcpInterface(
      host: hub[0],
      port: int.parse(hub[1]),
      uplink: true,
      onPacket: (raw) => hear(raw, 'hub'),
      label: 'hub',
      onDisconnect: () => say('the hub closed the connection'));
  await tcp.connect();
  t.addInterface(tcp);
  say('on ${hub[0]}');
  final dest = RnsDestination.hash(sharer, kFilesApp, kFilesAspects);
  if (share) {
    Future<void> announce() async {
      final p = await RnsAnnounceBuilder.build(me, kFilesApp, kFilesAspects);
      t.sendAnnounce(p.pack(), p.destHash);
    }

    t.onPathRequest = (w) {
      if (RnsCrypto.constantTimeEquals(w, dest)) unawaited(announce());
    };
    await announce();
    say('sharing $mb MiB as $name');
    Timer(Duration(seconds: a.length > 4 ? int.parse(a[4]) : 900), () => exit(0));
    return;
  }
  for (var i = 0; i < 12 && !t.hasPath(dest); i++) {
    t.requestPath(dest, force: true);
    await t.awaitPath(dest, const Duration(seconds: 10));
  }
  final path = t.pathFor(dest);
  if (path == null) {
    say('RESULT no path to the sharer');
    exit(2);
  }
  say('path: ${path.hops} hops via ${path.via}');
  final hashes = BytesBuilder();
  for (var i = 0; i < mb; i++) {
    hashes.add(_sha(file.pieceAt(i)));
  }
  final by = <String, int>{};
  final since = <String, int>{};
  final swarm = node.pieceSwarm(
      fileHash: file.id,
      size: file.size,
      pieceSize: _Made.piece,
      hashes: hashes.toBytes(),
      accept: (i, b) async {
        final via = (t.pathFor(dest)?.via ?? 'hub').split(':').first;
        since[via] ??= _t.elapsedMilliseconds;
        by[via] = (by[via] ?? 0) + 1;
        if (i % 10 == 0) say('$by MiB, memory ${ProcessInfo.currentRss >> 20} MB');
      })
    ..add([SwarmSource(RnsIdentity.fromPublicKey(sharer.getPublicKey()))]);
  final from = _t.elapsedMilliseconds;
  final limit = Timer(const Duration(minutes: 8), swarm.cancel);
  final ok = await swarm.run(patience: const Duration(seconds: 30));
  limit.cancel();
  final d = since['direct'];
  say('RESULT ${ok ? 'whole, every piece checked' : 'NOT WHOLE'}: $by MiB, '
      '${(mb * 1048.576 / ((_t.elapsedMilliseconds - from) / 1000)).round()} kB/s'
      '${d == null ? ', no direct lane' : ', direct ${((by['direct']! * 1048.576) / ((_t.elapsedMilliseconds - d) / 1000)).round()} kB/s from second ${((d - from) / 1000).toStringAsFixed(1)}'}');
  exit(ok && d != null ? 0 : 1);
}
