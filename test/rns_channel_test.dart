/*
 * A channel over a link: bytes arrive whole and in order both ways, over a
 * wire that loses, repeats and reorders packets; it ends with the link.
 */
import 'dart:async';
import 'dart:math';
import 'dart:typed_data';

import 'package:reticulum/reticulum.dart';
import 'package:test/test.dart';

class _Wire {
  _Wire({this.loss = 0, this.mix = false});
  double loss;
  final bool mix;
  final Random _r = Random(7);
  bool cut = false;
  late RnsRequestServer server;
  late RnsRequestClient client;

  void _carry(Uint8List raw, Future<bool> Function(RnsPacket) to) {
    final p = RnsPacket.parse(raw)!;
    // Only what the channel sends is at risk: the handshake has its own test.
    final channel = p.context == RnsContext.channel ||
        (p.packetType == RnsPacketType.proof && p.context == RnsContext.none);
    if (cut || (channel && _r.nextDouble() < loss)) return;
    void go() => unawaited(to(p));
    if (channel && mix) {
      Timer(Duration(milliseconds: _r.nextInt(12)), go);
      if (_r.nextInt(5) == 0) Timer(Duration(milliseconds: _r.nextInt(20)), go);
    } else {
      Timer.run(go);
    }
  }

  Future<RnsChannel> open(void Function(RnsChannel c, RnsLink l) served,
      {Duration silence = const Duration(minutes: 5)}) async {
    final station = await RnsIdentity.generate();
    server = RnsRequestServer(
      identity: station,
      destHash: RnsDestination.hash(station, 'xprs', ['wapp']),
      send: (raw) => _carry(raw, client.handlePacket),
    );
    server.register('/talk', (data, link) async {
      served(server.channelOf(link, silence: silence)!, link);
      return true;
    });
    client = RnsRequestClient(
      peer: RnsIdentity.fromPublicKey(station.getPublicKey()),
      appName: 'xprs',
      aspects: const ['wapp'],
      send: (raw) => _carry(raw, server.handlePacket),
      nextHopForDest: (_) => null,
      hasPathForDest: (_) => true,
    );
    expect(await client.open(), isTrue);
    expect(await client.request('/talk', null), true);
    return client.channel!;
  }
}

Uint8List _bytes(int n, int k) =>
    Uint8List.fromList(List.generate(n, (i) => (i * k + (i >> 8)) & 0xff));

Future<Uint8List> _all(RnsChannel c, {int stream = 0}) {
  final got = BytesBuilder();
  final done = Completer<Uint8List>();
  c.onData = (s, b, end) {
    if (s != stream) return;
    got.add(b);
    if (end) done.complete(got.toBytes());
  };
  return done.future;
}

void main() {
  for (final w in [
    ('a clean wire', _Wire()),
    ('a wire that loses, repeats and reorders', _Wire(loss: 0.15, mix: true)),
  ]) {
    test('both ways at once over ${w.$1}', () async {
      final up = _bytes(60000, 7), down = _bytes(90000, 13);
      late Future<Uint8List> atServer;
      late RnsChannel there;
      final here = await w.$2.open((c, _) {
        there = c;
        atServer = _all(c);
      });
      final atClient = _all(here);
      here.write(0, up, end: true);
      there.write(0, down.sublist(0, 5));
      there.write(0, down.sublist(5), end: true);
      expect(await atServer, up);
      expect(await atClient, down);
      if (w.$2.loss > 0) expect(here.repeated + there.repeated, isPositive);
      w.$2.client.close();
    }, timeout: const Timeout(Duration(minutes: 2)));
  }

  test('closing the link ends the channel at both ends, once', () async {
    final w = _Wire();
    var ended = 0;
    final here = await w.open((c, _) => c.onClosed = () => ended++);
    var endedHere = 0;
    here.onClosed = () => endedHere++;
    w.client.close();
    await Future<void>.delayed(const Duration(milliseconds: 50));
    expect([ended, endedHere], [1, 1]);
    expect(w.server.openLinks, 0);
    expect(w.client.channel, isNull);
  });

  test('the server closes it: the client is told', () async {
    final w = _Wire();
    late RnsLink link;
    final here = await w.open((_, l) => link = l);
    final over = Completer<void>();
    here.onClosed = over.complete;
    w.server.closeLink(link);
    await over.future.timeout(const Duration(seconds: 2));
  });

  test('a client that vanished is noticed by its silence', () async {
    final w = _Wire();
    final over = Completer<void>();
    await w.open((c, _) => c.onClosed = over.complete,
        silence: const Duration(milliseconds: 300));
    w.cut = true;
    await over.future.timeout(const Duration(seconds: 3));
    expect(w.server.openLinks, 0);
  });

  test('a close nobody encrypted under the link is ignored', () async {
    final w = _Wire();
    await w.open((_, __) {});
    await w.server.handlePacket(RnsPacket(
      destHash: w.client.linkId!,
      data: Uint8List.fromList(w.client.linkId!),
      destType: RnsDestType.link,
      packetType: RnsPacketType.data,
      context: RnsContext.linkClose,
    ));
    expect(w.server.openLinks, 1);
    w.client.close();
  });

  test('a proof somebody else signed settles nothing', () async {
    final w = _Wire();
    final here = await w.open((_, __) {});
    w.cut = true;
    Uint8List? sent;
    final c = RnsChannel(here.link, (raw) => sent = raw)..write(0, [1, 2, 3]);
    final h = RnsPacket.parse(sent!)!.packetHash();
    final p = RnsPacket(
      destHash: w.client.linkId!,
      data: Uint8List.fromList([...h, ...List.filled(64, 1)]),
      destType: RnsDestType.link,
      packetType: RnsPacketType.proof,
    );
    expect(await c.handleProof(p), isTrue);
    expect(c.idle, isFalse);
    c.close();
    w.client.close(notify: false);
  });
}
