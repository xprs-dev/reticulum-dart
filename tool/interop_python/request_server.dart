// A Dart request server for request_client.py: /small in one packet, /big
// (200 kB) as a response Resource. "python-ids" answers large responses
// under Reticulum's request id (RnsRequestServer.pythonRequestIds).
import 'dart:io';
import 'dart:typed_data';
import 'package:reticulum/reticulum.dart';

Future<void> main(List<String> a) async {
  RnsRequestServer.pythonRequestIds = a.isNotEmpty && a[0] == 'python-ids';
  final me = await RnsIdentity.generate();
  final dest = RnsDestination.hash(me, 'interop', const ['dreq']);
  late RnsTcpInterface tcp;
  final server = RnsRequestServer(
      identity: me, destHash: dest, send: (raw) => tcp.send(raw));
  final big = Uint8List.fromList(
      List.generate(200000, (i) => 'the quick brown fox '.codeUnitAt(i % 20)));
  server.register('/small', (data, link) async => Uint8List.fromList(
      [...'small:'.codeUnits, ...(data is List<int> ? data : const <int>[])]));
  server.register('/big', (data, link) async => big);
  tcp = RnsTcpInterface(host: '127.0.0.1', port: 47712, label: 'tcp',
      onPacket: (raw) async {
    final p = RnsPacket.parse(raw);
    if (p == null) return;
    final ka = RnsLink.keepaliveAnswer(p);
    if (ka != null) tcp.send(ka.pack());
    await server.handlePacket(p);
  });
  await tcp.connect();
  final stamp = await RnsStamps.generate(
      RnsStamps.destinationMaterial(dest, me.getPublicKey(),
          RnsDestination.nameHash('interop', const ['dreq'])),
      RnsStamps.destinationCost);
  tcp.send((await RnsAnnounceBuilder.build(me, 'interop', const ['dreq'],
          stamp: stamp))
      .pack());
  String hex(List<int> b) =>
      [for (final x in b) x.toRadixString(16).padLeft(2, '0')].join();
  print('DEST ${hex(dest)}');
  await Future<void>.delayed(const Duration(seconds: 90));
  exit(0);
}
