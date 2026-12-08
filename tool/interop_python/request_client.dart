// A Dart request client against request_server.py: /small and /big.
import 'dart:async';
import 'dart:io';
import 'dart:typed_data';
import 'package:reticulum/reticulum.dart';

Uint8List _hex(String h) => Uint8List.fromList([
      for (var i = 0; i < h.length; i += 2)
        int.parse(h.substring(i, i + 2), radix: 16)
    ]);

Future<void> main(List<String> a) async {
  final t = RnsTransport();
  final got = Completer<RnsAnnounce>();
  late final RnsRequestClient c;
  var ready = false;
  final tcp = RnsTcpInterface(host: '127.0.0.1', port: 47712, label: 'tcp',
      onPacket: (raw) async {
    final p = RnsPacket.parse(raw);
    if (p == null) return;
    if (ready && await c.handlePacket(p)) return;
    final ann = await t.ingest(p, 'tcp');
    if (ann != null && !got.isCompleted) got.complete(ann);
  });
  await tcp.connect();
  t.addInterface(tcp);
  t.requestPath(_hex(a[0]), force: true);
  final ann = await got.future.timeout(const Duration(seconds: 30));
  c = RnsRequestClient(
      peer: ann.identity,
      appName: 'interop',
      aspects: const ['req'],
      send: tcp.send,
      nextHopForDest: (d) => t.pathFor(d)?.nextHop,
      hasPathForDest: (d) => t.pathFor(d) != null,
      log: (m) => print('log: $m'));
  ready = true;
  final small = await c.request('/small', Uint8List.fromList([1, 2, 3]),
      timeout: const Duration(seconds: 15));
  print('/small: ${small is List<int> ? '${String.fromCharCodes(small.take(6))} +${small.length - 6} bytes' : small}');
  final big = await c.request('/big', null,
      timeout: const Duration(seconds: 30));
  print('/big: ${big is List<int> ? '${big.length} bytes, starts "${String.fromCharCodes(big.take(19))}"' : big}');
  exit(0);
}
