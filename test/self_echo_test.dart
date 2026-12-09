/*
 * A path through ourselves is never a path. A transport node re-airs announces
 * tagged with its own transport id, and on a broadcast bearer that frame can
 * come back — reflected by the access point, or from an address the loopback
 * filter does not recognise. Learning from it installs a route whose next hop
 * is this very node, and everything addressed to that destination then goes
 * nowhere. Measured on a promoted phone: "via lan, 3 hops, next hop = itself",
 * 140 messages held for relay, none delivered.
 */
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:reticulum/reticulum.dart';

class _FakeIface extends RnsInterface {
  _FakeIface(this._label);
  final String _label;
  final List<Uint8List> sent = [];
  @override
  String get label => _label;
  @override
  void send(Uint8List raw) => sent.add(raw);
}

void main() {
  test('our own rebroadcast, returning on a broadcast bearer, teaches nothing',
      () async {
    final me = Uint8List(16)..[0] = 0x99;
    final lan = _FakeIface('lan');
    final hub = _FakeIface('tcp');
    final t = RnsTransport(transportId: me)
      ..edgeQuiet = true
      ..addInterface(lan)
      ..addInterface(hub);

    // Somebody far away announces; we hear it on the hub and re-air it.
    final far = await RnsIdentity.generate();
    final ann = await RnsAnnounceBuilder.build(far, 'selfecho', const ['far']);
    expect(await t.ingest(ann, 'tcp'), isNotNull);
    expect(lan.sent.length, 1, reason: 'a promoted node re-airs onto the LAN');
    final viaHub = t.pathFor(ann.destHash)!.via;
    expect(viaHub, 'tcp');

    // That very frame comes back to us on the LAN.
    final echo = RnsPacket.parse(lan.sent.single)!;
    expect(echo.transportId, me, reason: 'it is tagged with our own id');
    await t.ingest(echo, 'lan');

    expect(t.pathFor(ann.destHash)!.via, 'tcp',
        reason: 'the real path must survive our own echo');
    expect(t.pathFor(ann.destHash)!.nextHop, isNot(me),
        reason: 'we must never route a destination through ourselves');
    expect(t.selfEchoDropped, greaterThan(0));
  });

  test('a genuine relay by ANOTHER transport node is still learned', () async {
    final me = Uint8List(16)..[0] = 0x99;
    final other = Uint8List(16)..[0] = 0x11;
    final lan = _FakeIface('lan');
    final t = RnsTransport(transportId: me)..addInterface(lan);

    final far = await RnsIdentity.generate();
    final ann = await RnsAnnounceBuilder.build(far, 'selfecho', const ['far']);
    final relayed = RnsPacket(
      destHash: ann.destHash,
      data: ann.data,
      packetType: RnsPacketType.announce,
      headerType: RnsHeaderType.header2,
      transportType: RnsTransportType.transport,
      transportId: other,
      hops: 1,
    );
    expect(await t.ingest(relayed, 'lan'), isNotNull);
    expect(t.pathFor(ann.destHash)!.nextHop, other);
    expect(t.selfEchoDropped, 0);
  });

  test('our own destination, come back through a hub, is no path and is not '
      'forwarded', () async {
    final me = Uint8List(16)..[0] = 0x99;
    final hub = Uint8List(16)..[0] = 0x22;
    final tcp = _FakeIface('tcp');
    final t = RnsTransport(transportId: me)..addInterface(tcp);

    final self = await RnsIdentity.generate();
    final ann = await RnsAnnounceBuilder.build(self, 'selfecho', const ['door']);
    t.sendAnnounce(ann.pack(), ann.destHash);
    tcp.sent.clear();

    // The hub re-airs our announce back to us, tagged with ITS id (bench
    // 2026-12-09: a desktop held "its own door via n5, 3 hops").
    final back = RnsPacket(
      destHash: ann.destHash,
      data: ann.data,
      packetType: RnsPacketType.announce,
      headerType: RnsHeaderType.header2,
      transportType: RnsTransportType.transport,
      transportId: hub,
      hops: 2,
    );
    await t.ingest(back, 'tcp');
    expect(t.pathFor(ann.destHash), isNull,
        reason: 'a path to ourselves is none');

    // A link request for that destination, addressed through us, stays here.
    final req = RnsPacket(
      destHash: ann.destHash,
      data: Uint8List(64),
      packetType: RnsPacketType.linkRequest,
      headerType: RnsHeaderType.header2,
      transportType: RnsTransportType.transport,
      transportId: me,
      hops: 2,
    );
    await t.ingest(req, 'tcp');
    expect(tcp.sent, isEmpty, reason: 'never sent back out to the hub');
  });

  test('a client that reconnects is reached on its new connection', () async {
    final me = Uint8List(16)..[0] = 0x99;
    final first = _FakeIface('tcps#1');
    final t = RnsTransport(transportId: me)..addInterface(first);
    final peer = await RnsIdentity.generate();
    final a1 = await RnsAnnounceBuilder.build(peer, 'selfecho', const ['door']);
    await t.ingest(a1, 'tcps#1');
    expect(t.pathFor(a1.destHash)!.via, 'tcps#1');

    // The client's socket closes; it comes back on a new one and announces.
    t.removeInterface(first);
    final second = _FakeIface('tcps#2');
    t.addInterface(second);
    // The same announce again (a node re-sends the one it built, or a hub
    // relays the copy already seen): only the dedup path sees it.
    await t.ingest(RnsPacket.parse(a1.pack())!, 'tcps#2');
    expect(t.pathFor(a1.destHash)!.via, 'tcps#2',
        reason: 'a path through a closed connection is no path');
  });
}
