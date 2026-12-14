// LXMF PROPAGATION INTEROP: our propagation node (LxmfRouter +
// LxmfPropagationNode) and two upstream LXMF clients, all on one local rnsd.
// Alice uploads a message for Bob through our node; Bob, who was never
// online, syncs it from our node. app/docs/lxmf.md section 3, step 1.
//
// Needs the reference tools (~/bin/claude-allow-lxmf-ref.sh sets them up):
//   dart run tool/lxmf_prop_interop.dart [port]
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:reticulum/reticulum.dart';

String _hx(List<int> b) =>
    b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

final _home = Platform.environment['HOME']!;
final _rnsd = '$_home/build-scratch/lxmf-ref/venv/bin/rnsd';
final _ref = '$_home/bin/lxmf-ref';

Future<void> main(List<String> args) async {
  final port = args.isNotEmpty ? int.parse(args[0]) : 5561;
  final dir = await Directory.systemTemp.createTemp('lxmf_prop_');
  final hubCfg = '${dir.path}/hub';
  final peerCfg = '${dir.path}/peer';
  await Directory(hubCfg).create();
  await Directory(peerCfg).create();
  await File('$hubCfg/config').writeAsString('''
[reticulum]
  enable_transport = True
  share_instance = No
[logging]
  loglevel = 3
[interfaces]
  [[TCPServer]]
    type = TCPServerInterface
    enabled = True
    listen_ip = 127.0.0.1
    listen_port = $port
''');
  await File('$peerCfg/config').writeAsString('''
[reticulum]
  enable_transport = False
  share_instance = No
[logging]
  loglevel = 3
[interfaces]
  [[Hub]]
    type = TCPClientInterface
    enabled = True
    target_host = 127.0.0.1
    target_port = $port
''');

  final rnsd = await Process.start(_rnsd, ['--config', hubCfg]);
  rnsd.stderr.transform(utf8.decoder).listen((l) => stdout.write('  [rnsd] $l'));
  Process? peer;
  var code = 1;
  final sw = Stopwatch()..start();
  Timer? pump;
  try {
    await Future<void>.delayed(const Duration(seconds: 3));

    // Python RNS 1.6.2 drops unstamped announces; the fleet switch is off
    // until 1.18.0 (memory: reticulum-python-1-6-interop), so on here.
    RnsStamps.stampAnnounces = true;
    RnsRequestServer.pythonRequestIds = true;
    final id = await RnsIdentity.generate();
    final transport = RnsTransport();
    final router = LxmfRouter(
      identity: id,
      send: transport.sendOnAll,
      nextHopFor: (peer) => transport.nextHopForIdentity(peer),
      identityForDest: (h) => transport.pathFor(h)?.identity,
      log: (m) => stdout.writeln('  [dart] $m'),
    );
    final node = LxmfPropagationNode(
      identity: id,
      store: LxmfMemoryPropagationStore(),
      name: 'X3INTEROP',
      version: 'test',
      onForUs: router.deliverPropagated,
      log: (m) => stdout.writeln('  [node] $m'),
    );
    router.propagationNode = node;

    var chain = Future<void>.value();
    final up = RnsTcpInterface(
      host: '127.0.0.1',
      port: port,
      label: 'rnsd',
      onPacket: (raw) {
        final p = RnsPacket.parse(raw);
        if (p == null) return;
        chain = chain.then((_) async {
          if (p.packetType == RnsPacketType.announce) {
            await transport.ingest(p, 'rnsd');
          } else {
            await router.handlePacket(p);
          }
        }).catchError((Object e) => stdout.writeln('  [dart] error: $e'));
      },
    );
    await up.connect();
    transport.addInterface(up);

    Future<void> announce() async {
      final a = await RnsAnnounceBuilder.build(
          id, kLxmfApp, kLxmfPropagationAspects,
          appData: router.propagationAnnounceData());
      transport.sendOnAll(a.pack());
    }

    await announce();
    // A test tool: re-announce every few seconds while the run lasts, so
    // rnsd answers the clients' path requests.
    pump = Timer.periodic(const Duration(seconds: 5), (_) => announce());

    final propHex = _hx(node.destHash);
    stdout.writeln('node propagation dest $propHex');
    peer = await Process.start(_ref, ['tool/lxmf_prop_peer.py', peerCfg, propHex]);
    final lines = <String>[];
    peer.stdout.transform(utf8.decoder).transform(const LineSplitter()).listen((l) {
      stdout.writeln('  [py] $l');
      lines.add(l);
    });
    peer.stderr.transform(utf8.decoder).transform(const LineSplitter())
        .listen((l) => stdout.writeln('  [py.e] $l'));
    final exit = await peer.exitCode.timeout(const Duration(minutes: 4),
        onTimeout: () => -1);
    stdout.writeln('peer exit $exit after ${sw.elapsed.inSeconds}s; node ${node.stats()}');
    final ok = lines.any((l) => l.startsWith('PEER_NODE_SEEN X3INTEROP')) &&
        lines.any((l) => l.startsWith('PEER_UPLOADED')) &&
        lines.any((l) => l.startsWith('PEER_BOB_GOT hello bob via the xprs node'));
    stdout.writeln(ok ? 'RESULT PASS' : 'RESULT FAIL');
    code = ok ? 0 : 1;
  } finally {
    pump?.cancel();
    peer?.kill();
    rnsd.kill();
    await dir.delete(recursive: true).catchError((_) => dir);
  }
  exit(code);
}
