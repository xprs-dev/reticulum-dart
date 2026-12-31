/*
 * Questions of others ("where is X?") are not sent to everybody. Until
 * 2026-12-31 each went to every interface under a new mark, and nodes that share
 * a home network and the public hubs asked each other in circles: 9,000 packets
 * a minute on the bench, every one of them read by every phone of the house.
 */
import 'dart:collection';
import 'dart:typed_data';

import 'package:reticulum/reticulum.dart';
import 'package:test/test.dart';

class _Iface extends RnsInterface {
  _Iface(this.label, {this.uplink = false, this.client = false, this.out});
  @override
  final String label;
  @override
  final bool uplink;
  @override
  final bool client;
  final void Function(Uint8List raw)? out;
  final List<Uint8List> sent = [];
  @override
  void send(Uint8List raw) {
    sent.add(raw);
    out?.call(raw);
  }
}

Uint8List _dest(int n) {
  final d = Uint8List(16);
  d[0] = n >> 8;
  d[1] = n;
  d[15] = 9;
  return d;
}

Uint8List _id(int n) => Uint8List(16)..[0] = n;

/// The question of a leaf, as it leaves it.
RnsPacket _question(Uint8List dest) {
  final probe = _Iface('probe');
  RnsTransport()
    ..addInterface(probe)
    ..requestPath(dest);
  return RnsPacket.parse(probe.sent.single)!;
}

void main() {
  setUpAll(() => RnsStamps.stampPathRequests = false);
  tearDownAll(() => RnsStamps.stampPathRequests = true);

  test('what a shared hub asks goes neither to other hubs nor into the house', () async {
    final hub = _Iface('hub', uplink: true), other = _Iface('other', uplink: true);
    final lan = _Iface('lan');
    final t = RnsTransport(transportId: _id(1))
      ..addInterface(hub)
      ..addInterface(other)
      ..addInterface(lan);
    for (var i = 0; i < 100; i++) {
      await t.ingest(_question(_dest(i)), 'hub');
    }
    expect(other.sent, isEmpty);
    expect(lan.sent, isEmpty);
  });

  test('a hub asks its hubs for a client, not its seventy other clients', () async {
    final up = _Iface('up', uplink: true);
    final clients = [for (var i = 0; i < 70; i++) _Iface('c$i', client: true)];
    final t = RnsTransport(transportId: _id(1))..addInterface(up);
    clients.forEach(t.addInterface);
    await t.ingest(_question(_dest(1)), 'c0');
    expect(up.sent, hasLength(1));
    expect(clients.expand((c) => c.sent), isEmpty);
    expect(t.pathAsksSpared, greaterThan(0));
  });

  test('a client that passes on for others is asked: a phone behind another station is found', () async {
    // reader -> T <- S <- phone: S is a client of T, the phone one of S.
    late RnsTransport tt, ss, phone;
    final toReader = _Iface('reader', client: true);
    final q = Queue<Future<void> Function()>();
    final tS = _Iface('S', client: true, out: (r) => q.add(() => ss.ingest(RnsPacket.parse(r)!, 'T')));
    final sT = _Iface('T', uplink: true, out: (r) => q.add(() => tt.ingest(RnsPacket.parse(r)!, 'S')));
    final sPhone = _Iface('phone', client: true);
    final pS = _Iface('S', uplink: true, out: (r) => q.add(() => ss.ingest(RnsPacket.parse(r)!, 'phone')));
    tt = RnsTransport(transportId: _id(1))..addInterface(toReader)..addInterface(tS);
    ss = RnsTransport(transportId: _id(2))..addInterface(sT)..addInterface(sPhone);
    phone = RnsTransport()..addInterface(pS);
    Future<void> settle() async {
      while (q.isNotEmpty) {
        await q.removeFirst()();
      }
    }

    final id = await RnsIdentity.generate();
    final ann = await RnsAnnounceBuilder.build(id, 'phone', const ['x']);
    phone.sendAnnounce(ann.pack(), ann.destHash);
    // T hears nothing of the phone, only that S asked for somebody else once.
    q.removeWhere((_) => false);
    await q.removeFirst()();
    q.clear();
    expect(tt.hasPath(ann.destHash), isFalse);
    final asked = _Iface('asked');
    RnsTransport(transportId: _id(2))
      ..addInterface(_Iface('x', client: true))
      ..addInterface(asked)
      ..requestPath(_dest(5));
    await tt.ingest(RnsPacket.parse(asked.sent.single)!, 'S');

    await tt.ingest(_question(ann.destHash), 'reader');
    await settle();
    expect(tt.hasPath(ann.destHash), isTrue);
    expect(
        toReader.sent.map((r) => RnsPacket.parse(r)!).where((p) => p.context == RnsContext.pathResponse),
        isNotEmpty);
  });

  test('three stations of one home on the same two hubs: a question ends', () async {
    final q = Queue<Future<void> Function()>();
    var packets = 0;
    final nodes = <RnsTransport>[];
    final hubs = [_Iface('h0'), _Iface('h1')];
    for (var n = 0; n < 3; n++) {
      final t = RnsTransport(transportId: _id(n + 1));
      nodes.add(t);
      for (final h in hubs) {
        t.addInterface(_Iface(h.label, uplink: true, out: (r) {
          packets++;
          // The hub hands it to the others.
          for (var o = 0; o < 3; o++) {
            if (o != n) q.add(() => nodes[o].ingest(RnsPacket.parse(r)!, h.label));
          }
        }));
      }
      t.addInterface(_Iface('lan', out: (r) {
        packets++;
        for (var o = 0; o < 3; o++) {
          if (o != n) q.add(() => nodes[o].ingest(RnsPacket.parse(r)!, 'lan'));
        }
      }));
    }
    // More destinations than the old memory of 512, all from the hubs.
    for (var i = 0; i < 1500; i++) {
      final p = _question(_dest(i));
      for (var n = 0; n < 3; n++) {
        q.add(() => nodes[n].ingest(p, 'h0'));
      }
    }
    while (q.isNotEmpty && packets < 50000) {
      await q.removeFirst()();
    }
    expect(packets, 0);

    // One of the house itself asks: each station asks on once, and it ends.
    q.add(() => nodes[0].ingest(_question(_dest(3000)), 'lan'));
    while (q.isNotEmpty && packets < 50000) {
      await q.removeFirst()();
    }
    expect(packets, inInclusiveRange(2, 6));
  });

  test('a question that comes round with its mark is not asked on again', () async {
    final up = _Iface('up', uplink: true);
    final t = RnsTransport(transportId: _id(1))
      ..addInterface(up)
      ..addInterface(_Iface('a', client: true))
      ..addInterface(_Iface('b', client: true));
    final p = _question(_dest(1));
    await t.ingest(p, 'a');
    final on = RnsPacket.parse(up.sent.single)!;
    expect(on.data.sublist(32, 48), p.data.sublist(32, 48), reason: 'the mark is the asker\'s');
    await t.ingest(on, 'b');
    expect(up.sent, hasLength(1));
  });
}
