// A hub whose table of bridged links is full makes room among the silent
// ones. It took the oldest, which on a busy hub is a transfer still running:
// every 100 MB download over hub1 stopped after 35 s (2026-12-27).
import 'dart:typed_data';

import 'package:reticulum/reticulum.dart';
import 'package:test/test.dart';

class _Iface extends RnsInterface {
  _Iface(this.label);
  @override
  final String label;
  final List<Uint8List> sent = [];
  @override
  void send(Uint8List raw) => sent.add(raw);
}

void main() {
  test('a link in use outlives any number of newer ones', () async {
    final was = RnsTransport.maxLinkRoutes;
    RnsTransport.maxLinkRoutes = 32;
    addTearDown(() => RnsTransport.maxLinkRoutes = was);
    final hubId = (await RnsIdentity.generate()).hash;
    final here = _Iface('a'), there = _Iface('b');
    final hub = RnsTransport(transportId: hubId)
      ..addInterface(here)
      ..addInterface(there);
    final seeder = await RnsIdentity.generate();
    await hub.ingest(
        await RnsAnnounceBuilder.build(seeder, 'xprs', const ['files']), 'b');

    Future<Uint8List> open() async {
      final l = await RnsLink.initiator(seeder, 'xprs', const ['files']);
      l.nextHop = hubId;
      final req = l.buildRequest();
      await hub.ingest(req, 'a');
      return l.linkId!;
    }

    var n = 0;
    Future<bool> passes(Uint8List link) async {
      there.sent.clear();
      await hub.ingest(
          RnsPacket(
              destHash: link,
              // Never the same bytes: a hub drops a packet it saw.
              data: Uint8List(64)..buffer.asByteData().setUint32(0, ++n),
              destType: RnsDestType.link,
              packetType: RnsPacketType.data),
          'a');
      return there.sent.isNotEmpty;
    }

    final busy = await open();
    expect(await passes(busy), isTrue);
    for (var i = 0; i < 100; i++) {
      await open();
      await Future<void>.delayed(const Duration(milliseconds: 2));
      expect(await passes(busy), isTrue, reason: 'after $i newer links');
    }
    expect(hub.linkRoutes, lessThanOrEqualTo(32));
    expect(hub.linkRoutesDropped, greaterThan(60));
  });
}
