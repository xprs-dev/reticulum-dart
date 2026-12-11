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
  _Iface(this._label);
  final String _label;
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
}
