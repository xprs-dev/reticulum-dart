// A Dart destination a Python initiator links to (keepalive_initiator.py):
// it answers the link and, unless "silent", the initiator's keepalives.
import 'dart:io';
import 'package:reticulum/reticulum.dart';

Future<void> main(List<String> a) async {
  final answer = a.isEmpty || a[0] != 'silent';
  final me = await RnsIdentity.generate();
  final links = <String, RnsLink>{};
  String hex(List<int> b) =>
      [for (final x in b) x.toRadixString(16).padLeft(2, '0')].join();
  late RnsTcpInterface tcp;
  tcp = RnsTcpInterface(host: '127.0.0.1', port: 47712, label: 'tcp',
      onPacket: (raw) async {
    final p = RnsPacket.parse(raw);
    if (p == null) return;
    if (p.packetType == RnsPacketType.linkRequest) {
      final l = await RnsLink.responder(me, p);
      links[hex(l.linkId!)] = l;
      tcp.send((await l.buildProof()).pack());
    } else if (p.destType == RnsDestType.link) {
      final l = links[hex(p.destHash)];
      if (l == null) return;
      if (p.context == RnsContext.lrrtt) l.handleRtt(p);
      final ka = answer ? RnsLink.keepaliveAnswer(p) : null;
      if (ka != null) tcp.send(ka.pack());
    }
  });
  await tcp.connect();
  // Reticulum 1.6.2 drops an unstamped announce.
  final dest = RnsDestination.hash(me, 'interop', const ['ka']);
  final sw = Stopwatch()..start();
  final stamp = await RnsStamps.generate(
      RnsStamps.destinationMaterial(dest, me.getPublicKey(),
          RnsDestination.nameHash('interop', const ['ka'])),
      RnsStamps.destinationCost);
  print('announce stamp in ${sw.elapsedMilliseconds} ms');
  final ann = await RnsAnnounceBuilder.build(me, 'interop', const ['ka'],
      stamp: stamp);
  tcp.send(ann.pack());
  print('DEST ${hex(ann.destHash)}');
  await Future<void>.delayed(const Duration(seconds: 60));
  exit(0);
}
