// A client that comes in on a hub hears at once where the hub's own
// destinations are, and nobody else hears it again.
import 'dart:async';
import 'dart:typed_data';

import 'package:reticulum/reticulum.dart';
import 'package:test/test.dart';

void main() {
  test('over a socket: the one that comes in is greeted, the others are not', () async {
    final hub = await RnsTransportClient.spawn();
    addTearDown(hub.close);
    final me = await RnsIdentity.generate();
    final ann = await RnsAnnounceBuilder.build(me, 'xprs', const ['files']);
    hub.sendAnnounce(ann.pack(), ann.destHash);
    final srv = RnsTcpServerInterface(
        port: 0, transport: hub, onPacket: (raw, via) => hub.ingestRaw(raw, via));
    await srv.bind();
    addTearDown(srv.close);

    Future<(RnsTcpInterface, List<Uint8List>)> come() async {
      final got = <Uint8List>[];
      final c = RnsTcpInterface(
          host: '127.0.0.1', port: srv.boundPort!, label: 'c', onPacket: got.add);
      await c.connect();
      addTearDown(c.close);
      for (var i = 0; i < 200 && got.isEmpty; i++) {
        await Future<void>.delayed(const Duration(milliseconds: 10));
      }
      return (c, got);
    }

    final (_, first) = await come();
    expect(first, hasLength(1));
    final p = RnsPacket.parse(first.single)!;
    expect(p.destHash, ann.destHash);
    expect(p.hops, 0);
    // What a client makes of it: a path to the hub's own destination.
    final t = RnsTransport();
    expect(await t.ingest(p, 'c'), isNotNull);
    expect(t.hasPath(ann.destHash), isTrue);

    final (_, second) = await come();
    expect(second, hasLength(1));
    expect(first, hasLength(1), reason: 'the one that was there already');
  });

  test('not a shared hub of somebody else, not a browser', () async {
    final t = RnsTransport();
    final ann = await RnsAnnounceBuilder.build(await RnsIdentity.generate(), 'xprs', const ['files']);
    final up = _Iface('up', uplink: true), page = _Iface('page', quiet: true), mine = _Iface('mine');
    for (final i in [up, page, mine]) {
      t.addInterface(i);
    }
    t.sendAnnounce(ann.pack(), ann.destHash, uplinks: false);
    for (final i in [up, page, mine]) {
      i.sent.clear();
      t.greet(i.label);
    }
    t.greet('gone');
    expect([up.sent.length, page.sent.length, mine.sent.length], [0, 0, 1]);
  });
}

class _Iface implements RnsInterface {
  @override
  bool get client => false;
  _Iface(this.label, {this.uplink = false, this.quiet = false});
  @override
  final String label;
  @override
  final bool uplink, quiet;
  @override
  bool get announceOnly => false;
  @override
  bool get edge => false;
  @override
  int get speedRank => 2;
  @override
  int get hardwareMtu => 500;
  final sent = <Uint8List>[];
  @override
  void send(Uint8List raw) => sent.add(raw);
}
