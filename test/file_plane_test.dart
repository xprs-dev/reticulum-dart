// The file plane (lib/src/services/files/file_plane.dart): two hosts, each
// with its transport and its files in isolates, a hub between them.
import 'dart:async';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:reticulum/reticulum.dart';
import 'package:test/test.dart';

final _t = Stopwatch()..start();
const verbose = bool.fromEnvironment('V');

class _Wire implements RnsInterface {
  @override
  bool get client => false;
  _Wire(this.label);
  @override
  final String label;
  late void Function(Uint8List raw) far;
  int bytes = 0;
  @override
  void send(Uint8List raw) {
    bytes += raw.length;
    scheduleMicrotask(() => far(raw));
  }

  @override
  int get speedRank => 2;
  @override
  int get hardwareMtu => 16384;
  @override
  bool get announceOnly => false;
  @override
  bool get edge => false;
  @override
  bool get uplink => false;
  @override
  bool get quiet => false;
}

class _Host {
  _Host(this.id, this.source);
  final RnsIdentity id;
  final CompositeFileSource source;
  late final RnsTransportClient t;
  late final FileTransferNode node;
  final quota = ServeQuota();
  final served = <String>[];
  final stored = <Uint8List>[];
  DepositVerdict verdict = const DepositVerdict.reject('no');

  Future<void> start({required bool direct}) async {
    t = await RnsTransportClient.spawn();
    node = FileTransferNode(
      identity: id,
      source: source,
      send: t.sendLinkAware,
      serveQuota: quota,
    );
    node.plane = await FilePlane.spawn(FilePlaneHost(
      identity: id,
      transport: t,
      source: source,
      quota: quota,
      direct: direct,
      requestPath: t.requestPath,
      onPacket: hear,
      onServed: (h, who) => served.add(who),
      onDepositOffer: (sha, size, ext, pub, sig, link) => verdict,
      onDepositStore: (sha, bytes, origin, tier, ext) => stored.add(bytes),
      onProgress: node.noteProgress,
      log: (m) => verbose ? print('${_t.elapsedMilliseconds} $m') : null,
    ));
    expect(node.plane, isNotNull);
  }

  Future<void> hear(Uint8List raw, String via) async {
    final p = RnsPacket.parse(raw)!;
    if (p.packetType == RnsPacketType.linkRequest) {
      t.noteLinkIface(RnsLink.linkIdFromRequest(p), via);
    }
    if (p.destType == RnsDestType.link) t.noteLinkIface(p.destHash, via);
    if (await node.handlePacket(p, arrivalHwMtu: t.hwMtuForVia(via))) return;
    t.ingestRaw(raw, via);
  }

  void stop() {
    node.plane?.close();
    t.close();
  }
}

Uint8List _file(int n, int seed) {
  final f = Uint8List(n);
  for (var i = 0, x = seed; i < n; i++) {
    x = (1103515245 * x + 12345) & 0x7fffffff;
    f[i] = x >> 16;
  }
  return f;
}

Uint8List _sha(Uint8List b) => Uint8List.fromList(crypto.sha256.convert(b).bytes);

Uint8List _hashes(Uint8List f, int ps) {
  final b = BytesBuilder();
  for (var o = 0; o < f.length; o += ps) {
    b.add(_sha(Uint8List.sublistView(f, o, (o + ps).clamp(0, f.length))));
  }
  return b.toBytes();
}

void main() {
  late _Host a, b;
  late List<_Wire> wires;
  late MemoryFileSource held;
  final film = _file(6 << 20, 3), note = _file(3000, 4);

  Future<void> meet({bool direct = false}) async {
    held = MemoryFileSource()
      ..add(film)
      ..add(note);
    a = _Host(await RnsIdentity.generate(), CompositeFileSource([]));
    b = _Host(await RnsIdentity.generate(), CompositeFileSource([held]));
    await a.start(direct: direct);
    await b.start(direct: direct);
    final hub = RnsTransport()..transportId = (await RnsIdentity.generate()).hash;
    wires = [];
    for (final d in [a, b]) {
      final up = _Wire('hub'), down = _Wire('client${wires.length}');
      up.far = (raw) => hub.ingest(RnsPacket.parse(raw)!, down.label);
      down.far = (raw) => d.hear(raw, 'hub');
      d.t.addInterface(up);
      hub.addInterface(down);
      wires.addAll([up, down]);
    }
    b.t.sendOnAll((await RnsAnnounceBuilder.build(b.id, kFilesApp, kFilesAspects))
        .pack());
    expect(
        await a.t.awaitPath(b.node.filesDestHash, const Duration(seconds: 5)), isTrue);
  }

  tearDown(() {
    a.stop();
    b.stop();
  });

  RnsIdentity pubOf(_Host h) => RnsIdentity.fromPublicKey(h.id.getPublicKey());

  Future<(bool, Uint8List)> load({Uint8List? hashes, void Function(int)? at}) async {
    const ps = 1 << 18;
    final got = Uint8List(film.length);
    var n = 0;
    final swarm = a.node.pieceSwarm(
        fileHash: _sha(film),
        size: film.length,
        pieceSize: ps,
        hashes: hashes ?? _hashes(film, ps),
        accept: (i, bytes) async {
          got.setAll(i * ps, bytes);
          at?.call(++n);
        })
      ..add([SwarmSource(pubOf(b))]);
    return (await swarm.run(), got);
  }

  test('pieces, a whole file, a range and a deposit, each worked in the plane',
      () async {
    await meet();
    // The host is free meanwhile: how long it was held at most.
    final sw = Stopwatch()..start();
    var longest = 0;
    final beat = Timer.periodic(const Duration(milliseconds: 5), (_) {
      if (sw.elapsedMilliseconds > longest) longest = sw.elapsedMilliseconds;
      sw.reset();
    });
    final (ok, got) = await load();
    beat.cancel();
    print('6 MiB; the host was held $longest ms at most');
    expect(ok, isTrue);
    expect(_sha(got), _sha(film));
    expect(b.served, isNotEmpty);
    expect(b.quota.status()['servedToday'], greaterThanOrEqualTo(0));

    expect(await a.node.fetch(_sha(note), pubOf(b)), note);
    expect(await a.node.fetch(_sha(_file(9, 9)), pubOf(b)), isNull);

    final r = await a.node.readRange(pubOf(b), _sha(film), 1000, 5000);
    expect(r!.size, film.length);
    expect(r.bytes, Uint8List.sublistView(film, 1000, 6000));

    final gift = _file(70000, 8);
    Future<bool> give() => a.node.deposit(_sha(gift), gift, 'jpg', Uint8List(32),
        Uint8List(64), pubOf(b), timeout: const Duration(seconds: 15));
    expect(await give(), isFalse);
    b.verdict = const DepositVerdict.accept(1, 'x', 'jpg');
    expect(await give(), isTrue);
    expect(b.stored.single, gift);
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('a holder that was started again is read from, not taken for gone', () async {
    await meet();
    Future<int?> read() async =>
        (await a.node.readRange(pubOf(b), _sha(film), 0, 100))?.bytes.length;
    expect(await read(), 100);
    // The same station, a new program: it knows nothing of the kept link.
    final id = b.id;
    b.stop();
    b = _Host(id, CompositeFileSource([held]));
    await b.start(direct: false);
    b.t.addInterface(wires[2]);
    wires[3].far = (raw) => b.hear(raw, 'hub');
    await Future<void>.delayed(const Duration(milliseconds: 3200));
    final sw = Stopwatch()..start();
    expect(await read(), 100);
    expect(sw.elapsed, lessThan(const Duration(seconds: 9)));
    expect(await read(), 100, reason: 'and the new link is kept');
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('a wrong piece is refused, and what may not be served is not', () async {
    await meet();
    final bad = _hashes(film, 1 << 18)..[0] ^= 1;
    expect((await load(hashes: bad)).$1, isFalse);
    b.quota
      ..enabled = true
      ..servingAllowed = false;
    b.served.clear();
    expect((await load()).$1, isFalse);
    expect(b.served, isEmpty);
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('direct lanes are the plane\'s own: the hub is spared and the host sees '
      'no packet of them', () async {
    await meet(direct: true);
    // The lane may come up after the last piece did; the next file uses it.
    var label = false;
    for (var i = 0; i < 8 && !label; i++) {
      expect((await load()).$1, isTrue);
      label = await a.t.awaitPath(
          b.node.filesDestHash, const Duration(seconds: 2),
          until: (e) => e.via.startsWith(DirectLanes.labelOf('')));
    }
    expect(label, isTrue);
    final before = wires[3].bytes + wires[1].bytes;
    expect((await load()).$1, isTrue);
    expect(wires[3].bytes + wires[1].bytes - before, lessThan(film.length ~/ 4));
    expect(a.t.speedRankOf(a.t.pathFor(b.node.filesDestHash)!.via), 4);
    a.node.plane!.direct = false;
    expect((await load()).$1, isTrue, reason: 'the hub again');
  }, timeout: const Timeout(Duration(minutes: 2)));
}
