// A Dart node that announced nothing on this connection: Python finds its
// destination only if the path request is answered (own_path.py).
import 'dart:io';
import 'package:reticulum/reticulum.dart';

Future<void> main() async {
  final me = await RnsIdentity.generate();
  final t = RnsTransport(transportId: me.hash, log: print);
  // Announced before there was anybody to hear it. Reticulum 1.6.2 drops an
  // unstamped announce, an answer included.
  final dest = RnsDestination.hash(me, 'interop', const ['own']);
  final stamp = await RnsStamps.generate(
      RnsStamps.destinationMaterial(dest, me.getPublicKey(),
          RnsDestination.nameHash('interop', const ['own'])),
      RnsStamps.destinationCost);
  final ann = await RnsAnnounceBuilder.build(me, 'interop', const ['own'],
      stamp: stamp);
  t.sendAnnounce(ann.pack(), ann.destHash);
  final tcp = RnsTcpInterface(
      host: '127.0.0.1',
      port: 47712,
      label: 'tcp',
      uplink: true,
      onPacket: (raw) {
        final p = RnsPacket.parse(raw);
        if (p != null) t.ingest(p, 'tcp');
      });
  await tcp.connect();
  t.addInterface(tcp);
  print('DEST ${[for (final x in ann.destHash) x.toRadixString(16).padLeft(2, '0')].join()}');
  await Future<void>.delayed(const Duration(seconds: 30));
  print('answered ${t.ownPathAnswers}');
  exit(0);
}
