// A peer that keeps its connection open and reads nothing: what we send it
// must not pile up here (n5 was killed three times in a day, 2026-12-30).
import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:reticulum/reticulum.dart';
import 'package:test/test.dart';

class _Registry implements RnsInterfaceRegistry {
  final held = <RnsInterface>[];
  @override
  void addInterface(RnsInterface iface) => held.add(iface);
  @override
  void removeInterface(RnsInterface iface) => held.remove(iface);
  @override
  dynamic noSuchMethod(Invocation i) => null;
}

void main() {
  const quiet = Duration(milliseconds: 400);
  final packet = Uint8List(64 << 10)..fillRange(0, 64 << 10, 5);

  /// Sends until [done], at most 20 s; true when it came to that.
  Future<bool> sendUntil(void Function() send, bool Function() done) async {
    final sw = Stopwatch()..start();
    while (!done() && sw.elapsed < const Duration(seconds: 20)) {
      try {
        send();
      } catch (_) {}
      await Future<void>.delayed(const Duration(milliseconds: 5));
    }
    return done();
  }

  test('a hub that reads nothing is given up, once', () async {
    final hub = await ServerSocket.bind('127.0.0.1', 0);
    final got = <Socket>[];
    // Never listened to: the hub reads nothing. It goes on sending.
    hub.listen(got.add);
    var downs = 0;
    final c = RnsTcpInterface(
        host: '127.0.0.1',
        port: hub.port,
        stallAfter: quiet,
        onPacket: (_) {},
        onDisconnect: () => downs++);
    await c.connect();
    expect(await sendUntil(() => c.send(packet), () => downs > 0), isTrue);
    expect(c.isConnected, isFalse);
    expect(() => c.send(packet), throwsStateError);
    await Future<void>.delayed(const Duration(milliseconds: 200));
    expect(downs, 1);
    await c.close();
    for (final s in got) {
      s.destroy();
    }
    await hub.close();
  });

  test('a client that reads nothing is dropped, the others stay', () async {
    final reg = _Registry();
    final srv = RnsTcpServerInterface(
        port: 0, transport: reg, stallAfter: quiet, onPacket: (_, _) {});
    await srv.bind();
    final deaf = await Socket.connect('127.0.0.1', srv.boundPort!);
    final well = await Socket.connect('127.0.0.1', srv.boundPort!);
    var heard = 0;
    well.listen((d) => heard += d.length);
    await sendUntil(() {}, () => reg.held.length == 2);
    var sent = 0;
    expect(
        await sendUntil(() {
          for (final i in List.of(reg.held)) {
            i.send(packet);
          }
          sent++;
        }, () => reg.held.length == 1),
        isTrue);
    expect(srv.connectionCount, 1);
    final whole = sent * hdlcFrame(packet).length;
    await sendUntil(() {}, () => heard >= whole);
    expect(heard, whole, reason: 'the one that reads got every byte');
    deaf.destroy();
    well.destroy();
    await srv.close();
  });

  test('a slow reader that moves keeps its connection and the order', () async {
    final hub = await ServerSocket.bind('127.0.0.1', 0);
    final got = <Uint8List>[];
    hub.listen((s) {
      final frames = RnsHdlcDeframer();
      late StreamSubscription<Uint8List> sub;
      sub = s.listen((d) {
        got.addAll(frames.feed(d));
        sub.pause(Future<void>.delayed(const Duration(milliseconds: 2)));
      });
    });
    var downs = 0;
    final c = RnsTcpInterface(
        host: '127.0.0.1',
        port: hub.port,
        stallAfter: const Duration(seconds: 3),
        onPacket: (_) {},
        onDisconnect: () => downs++);
    await c.connect();
    for (var i = 0; i < 200; i++) {
      c.send(Uint8List.fromList(List.filled(60000, i)));
    }
    expect(await sendUntil(() {}, () => got.length == 200), isTrue);
    expect([for (final p in got) p.first], [for (var i = 0; i < 200; i++) i]);
    expect(downs, 0);
    await c.close();
    await hub.close();
  });
}
