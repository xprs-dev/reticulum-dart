// The way back of a link on a busy hub. The table of them took the first noted
// when it was full, in use or not: a login that waited 6 s for its answer
// never got it (hub1, 2026-12-27).
import 'dart:typed_data';

import 'package:reticulum/reticulum.dart';
import 'package:test/test.dart';

class _Iface extends RnsInterface {
  _Iface(this.label);
  @override
  final String label;
  @override
  bool get quiet => true;
  int sent = 0;
  @override
  void send(Uint8List raw) => sent++;
}

void main() {
  Uint8List id(int n) =>
      Uint8List(16)..buffer.asByteData().setUint32(0, n);
  Uint8List frame(int n) => RnsPacket(
          destHash: id(n),
          data: Uint8List(64),
          destType: RnsDestType.link,
          packetType: RnsPacketType.data)
      .pack();

  late RnsTransport hub;
  late _Iface browser;
  setUp(() {
    final was = RnsTransport.maxLinkIface;
    RnsTransport.maxLinkIface = 32;
    addTearDown(() => RnsTransport.maxLinkIface = was);
    browser = _Iface('ws#1');
    hub = RnsTransport()..addInterface(browser);
  });

  bool answered(int n) {
    final before = browser.sent;
    hub.sendLinkAware(frame(n));
    return browser.sent == before + 1;
  }

  test('a link in use keeps its way among any number of newer ones', () {
    hub.noteLinkIface(id(1), 'ws#1');
    for (var n = 100; n < 300; n++) {
      hub.noteLinkIface(id(n), 'tcp');
      if (n.isEven) {
        hub.noteLinkIface(id(1), 'ws#1'); // it said something
      }
      expect(answered(1), isTrue, reason: 'after ${n - 99} newer links');
    }
  });

  test('answering alone keeps it, and the one silent longest goes', () {
    hub
      ..noteLinkIface(id(1), 'ws#1')
      ..noteLinkIface(id(2), 'ws#1');
    for (var n = 100; n < 130; n++) {
      hub.noteLinkIface(id(n), 'tcp');
    }
    expect(answered(1), isTrue); // now 2 is the oldest
    hub.noteLinkIface(id(200), 'tcp');
    expect(answered(2), isFalse);
    expect(answered(1), isTrue);
  });
}
