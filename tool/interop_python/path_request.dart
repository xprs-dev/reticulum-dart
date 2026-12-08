import 'dart:async';
import 'dart:io';
import 'dart:typed_data';
import 'package:reticulum/reticulum.dart';

Uint8List _hex(String h) => Uint8List.fromList(
    [for (var i = 0; i < h.length; i += 2) int.parse(h.substring(i, i + 2), radix: 16)]);

Future<void> main(List<String> a) async {
  RnsStamps.stampPathRequests = a[1] == 'stamped';
  final t = RnsTransport();
  final got = Completer<RnsAnnounce>();
  late RnsTcpInterface tcp;
  tcp = RnsTcpInterface(host: '127.0.0.1', port: 47712, label: 'tcp',
      onPacket: (raw) async {
    final p = RnsPacket.parse(raw);
    if (p == null) return;
    final ann = await t.ingest(p, 'tcp');
    if (ann != null && !got.isCompleted) got.complete(ann);
  });
  await tcp.connect();
  t.addInterface(tcp);
  final sw = Stopwatch()..start();
  t.requestPath(_hex(a[0]), force: true);
  await t.pathRequestsSent;
  final stampMs = sw.elapsedMilliseconds;
  try {
    final ann = await got.future.timeout(const Duration(seconds: 8));
    print('${a[1]}: ANSWERED in ${sw.elapsedMilliseconds} ms (stamp $stampMs ms), path hops ${t.pathFor(ann.destHash)?.hops}');
  } on TimeoutException {
    print('${a[1]}: NO ANSWER in 8 s');
  }
  exit(0);
}
