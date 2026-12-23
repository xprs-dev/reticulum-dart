/*
 * A path request for one of our destinations is handed up to the host (which
 * answers it by announcing), whatever other requests the node heard just
 * before. The window that keeps a burst from making a burst of announces is
 * per destination: one window for all let a hub's traffic of requests for
 * others swallow every request for us (measured 2026-12-11, a desktop on the
 * public hubs answered none and no browser could link to it).
 */
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:reticulum/reticulum.dart';

class _Iface extends RnsInterface {
  _Iface(this._label, {this.uplink = false});
  final String _label;
  @override
  final bool uplink;
  final List<Uint8List> sent = [];
  @override
  String get label => _label;
  @override
  void send(Uint8List raw) => sent.add(raw);
}

RnsPacket _pathRequest(Uint8List dest) {
  final probe = _Iface('probe');
  RnsTransport()
    ..addInterface(probe)
    ..requestPath(dest);
  return RnsPacket.parse(probe.sent.single)!;
}

Uint8List _dest(int b) => Uint8List.fromList(List.filled(16, b));

void main() {
  setUpAll(() => RnsStamps.stampPathRequests = false);
  tearDownAll(() => RnsStamps.stampPathRequests = true);

  test('a request for us right after one for somebody else is handed up', () async {
    final t = RnsTransport()..addInterface(_Iface('hub'));
    final asked = <int>[];
    t.onPathRequest = (d) => asked.add(d.first);
    await t.ingest(_pathRequest(_dest(1)), 'hub');
    await t.ingest(_pathRequest(_dest(2)), 'hub');
    await t.ingest(_pathRequest(_dest(3)), 'hub');
    expect(asked, [1, 2, 3]);
  });

  test('the same destination asked again within 2 s is handed up once', () async {
    final t = RnsTransport()..addInterface(_Iface('hub'));
    var asked = 0;
    t.onPathRequest = (_) => asked++;
    await t.ingest(_pathRequest(_dest(7)), 'hub');
    await t.ingest(_pathRequest(_dest(7)), 'hub');
    expect(asked, 1);
  });

  test('one of ours is answered at once, to the asker alone, however often '
      'we announced', () async {
    final hub = _Iface('hub', uplink: true), other = _Iface('other', uplink: true);
    final lan = _Iface('lan');
    final us = RnsTransport(transportId: Uint8List(16)..[0] = 1)
      ..addInterface(hub)
      ..addInterface(other)
      ..addInterface(lan);
    var handedUp = 0;
    us.onPathRequest = (_) => handedUp++;
    final id = await RnsIdentity.generate();
    final ann = await RnsAnnounceBuilder.build(id, 'asked', const ['x']);
    us.sendAnnounce(ann.pack(), ann.destHash);
    us.sendAnnounce(ann.pack(), ann.destHash); // held back from the hubs
    for (final i in [hub, other, lan]) {
      i.sent.clear();
    }

    await us.ingest(_pathRequest(ann.destHash), 'hub');
    expect(hub.sent, hasLength(1));
    expect(other.sent, isEmpty);
    expect(lan.sent, isEmpty);
    expect(handedUp, 0, reason: 'nothing announced to everybody for it');
    final answer = RnsPacket.parse(hub.sent.single)!;
    expect(answer.context, RnsContext.pathResponse);

    // Who asked now has the path.
    final asker = RnsTransport(transportId: Uint8List(16)..[0] = 2)
      ..addInterface(_Iface('up'));
    await asker.ingest(answer, 'up');
    expect(asker.hasPath(ann.destHash), isTrue);

    await us.ingest(_pathRequest(ann.destHash), 'hub');
    expect(hub.sent, hasLength(1), reason: 'once in 2 s for one asker');
    await us.ingest(_pathRequest(ann.destHash), 'lan');
    expect(lan.sent, hasLength(1), reason: 'another asker has its own');
    expect(handedUp, 1);
  });
}
