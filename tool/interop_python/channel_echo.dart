// The Dart half of channel_echo.py:
//   dart run tool/interop_python/channel_echo.dart client <hash>
//   dart run tool/interop_python/channel_echo.dart server       DEST <hash>
import 'dart:async';
import 'dart:io';
import 'dart:typed_data';
import 'package:reticulum/reticulum.dart';

String _hex(List<int> b) =>
    [for (final x in b) x.toRadixString(16).padLeft(2, '0')].join();
Uint8List _un(String h) => Uint8List.fromList([
      for (var i = 0; i < h.length; i += 2)
        int.parse(h.substring(i, i + 2), radix: 16)
    ]);

Future<void> _server() async {
  final me = await RnsIdentity.generate();
  const aspects = ['dreq'];
  final dest = RnsDestination.hash(me, 'interop', aspects);
  late RnsTcpInterface tcp;
  final server = RnsRequestServer(
      identity: me, destHash: dest, send: (raw) => tcp.send(raw));
  server.register('/talk', (data, link) async {
    final c = server.channelOf(link)!;
    c.onData = (s, b, end) => c.write(s, b, end: end);
    c.onClosed = () => print('closed, ${c.repeated} repeated');
    return true;
  });
  tcp = RnsTcpInterface(host: '127.0.0.1', port: 47712, label: 'tcp',
      onPacket: (raw) async {
    final p = RnsPacket.parse(raw);
    if (p != null) await server.handlePacket(p);
  });
  await tcp.connect();
  final stamp = await RnsStamps.generate(
      RnsStamps.destinationMaterial(dest, me.getPublicKey(),
          RnsDestination.nameHash('interop', aspects)),
      RnsStamps.destinationCost);
  tcp.send((await RnsAnnounceBuilder.build(me, 'interop', aspects,
          stamp: stamp))
      .pack());
  print('DEST ${_hex(dest)}');
}

Future<void> _client(String hash) async {
  final t = RnsTransport();
  final got = Completer<RnsAnnounce>();
  RnsRequestClient? c;
  final tcp = RnsTcpInterface(host: '127.0.0.1', port: 47712, label: 'tcp',
      onPacket: (raw) async {
    final p = RnsPacket.parse(raw);
    if (p == null || (await c?.handlePacket(p) ?? false)) return;
    final ann = await t.ingest(p, 'tcp');
    if (ann != null && !got.isCompleted) got.complete(ann);
  });
  await tcp.connect();
  t.addInterface(tcp);
  t.requestPath(_un(hash), force: true);
  final ann = await got.future.timeout(const Duration(seconds: 30));
  c = RnsRequestClient(
      peer: ann.identity,
      appName: 'interop',
      aspects: const ['req'],
      send: tcp.send,
      nextHopForDest: (d) => t.pathFor(d)?.nextHop,
      hasPathForDest: (d) => t.pathFor(d) != null);
  print('talk: ${await c.request('/talk', null, timeout: const Duration(seconds: 15))}');
  final ch = c.channel!;
  final want = Uint8List.fromList([
    for (var i = 0; i < 1000; i++) ...'the quick brown fox '.codeUnits,
    for (var i = 0; i < 20000; i++) (i * 7 + (i >> 8)) & 255,
  ]);
  final back = BytesBuilder(), all = Completer<void>();
  ch.onData = (_, b, __) {
    back.add(b);
    if (back.length >= want.length && !all.isCompleted) all.complete();
  };
  final sw = Stopwatch()..start();
  ch.write(0, want);
  await all.future
      .timeout(const Duration(seconds: 60), onTimeout: () {});
  print('dart client: ${back.length} bytes back, '
      '${_hex(back.toBytes()) == _hex(want) ? 'the same' : 'DIFFERENT'} '
      'in ${sw.elapsedMilliseconds} ms, ${ch.repeated} repeated');
  c.close();
  await Future<void>.delayed(const Duration(milliseconds: 200));
}

Future<void> main(List<String> a) async {
  if (a.first == 'server') {
    await _server();
    await Future<void>.delayed(const Duration(seconds: 90));
  } else {
    await _client(a[1]);
  }
  exit(0);
}
