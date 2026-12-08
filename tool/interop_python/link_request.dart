import 'dart:async';
import 'dart:io';
import 'dart:typed_data';
import 'package:reticulum/reticulum.dart';

Uint8List _hex(String h) => Uint8List.fromList(
    [for (var i = 0; i < h.length; i += 2) int.parse(h.substring(i, i + 2), radix: 16)]);

Future<void> main(List<String> a) async {
  RnsStamps.stampLinkRequests = a[1] == 'stamped';
  final t = RnsTransport();
  final got = Completer<RnsAnnounce>();
  final proof = Completer<RnsPacket>();
  RnsLink? link;
  late RnsTcpInterface tcp;
  tcp = RnsTcpInterface(host: '127.0.0.1', port: 47712, label: 'tcp',
      onPacket: (raw) async {
    final p = RnsPacket.parse(raw);
    if (p == null) return;
    if (link?.linkId != null && p.packetType == RnsPacketType.proof &&
        p.destHash.toString() == link!.linkId!.toString() && !proof.isCompleted) {
      proof.complete(p);
      return;
    }
    final ann = await t.ingest(p, 'tcp');
    if (ann != null && !got.isCompleted) got.complete(ann);
  });
  await tcp.connect();
  t.addInterface(tcp);
  t.requestPath(_hex(a[0]), force: true);
  final ann = await got.future.timeout(const Duration(seconds: 20));
  print('announced link cost: ${RnsStamps.linkCostOf(ann.destHash)}');
  final sw = Stopwatch()..start();
  link = await RnsLink.initiator(ann.identity, 'interop', const ['pr']);
  final keyMs = sw.elapsedMilliseconds;
  tcp.send(link.buildRequest().pack());
  try {
    final pr = await proof.future.timeout(const Duration(seconds: 8));
    final rtt = await link.handleProof(pr);
    if (rtt != null) tcp.send(rtt.pack());
    print('${a[1]}: PROVED in ${sw.elapsedMilliseconds} ms (key $keyMs ms), status ${link.status}');
  } on TimeoutException {
    print('${a[1]}: NO PROOF in 8 s (key $keyMs ms)');
  }
  await Future.delayed(const Duration(seconds: 1));
  exit(0);
}
