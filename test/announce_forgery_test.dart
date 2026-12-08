/*
 * A re-announce of a known destination skipped the signature check whenever
 * its key and app_data matched: a copy with any signature at all, sent from
 * another interface or with fewer hops, repointed the path to the sender.
 * Reticulum verifies every announce. The shortcut now only takes a copy that
 * cannot move the path (same interface, same next hop, no fewer hops).
 */
import 'dart:typed_data';

import 'package:reticulum/reticulum.dart';
import 'package:test/test.dart';

class _Iface extends RnsInterface {
  _Iface(this._label);
  final String _label;
  @override
  String get label => _label;
  @override
  void send(Uint8List raw) {}
}

RnsPacket _forged(RnsPacket genuine, {int hops = 0}) {
  final d = Uint8List.fromList(genuine.data);
  // The signature sits after key(64) + name hash(10) + random hash(10).
  for (var i = 84; i < 84 + 64; i++) {
    d[i] = 0;
  }
  d[74] ^= 0xff; // a new random hash: not a byte-identical duplicate
  return RnsPacket(
    destHash: genuine.destHash,
    data: d,
    headerType: RnsHeaderType.header1,
    transportType: RnsTransportType.broadcast,
    destType: genuine.destType,
    packetType: RnsPacketType.announce,
    context: RnsContext.none,
    hops: hops,
  );
}

void main() {
  test('a forged copy from another interface does not move the path',
      () async {
    final t = RnsTransport()
      ..addInterface(_Iface('tcp'))
      ..addInterface(_Iface('evil'));
    final x = await RnsIdentity.generate();
    final ann = await RnsAnnounceBuilder.build(x, 'forgery', const ['x'],
        appData: Uint8List.fromList('X3ABCD'.codeUnits));
    final hopped = RnsPacket.parse(ann.pack())!..hops = 2;
    expect(await t.ingest(hopped, 'tcp'), isNotNull);
    expect(t.pathFor(ann.destHash)!.via, 'tcp');

    expect(await t.ingest(_forged(ann), 'evil'), isNull,
        reason: 'its signature is checked, and fails');
    expect(t.pathFor(ann.destHash)!.via, 'tcp');
    expect(t.pathFor(ann.destHash)!.hops, 3);
  });

  test('a genuine re-announce on the same route is still taken', () async {
    final t = RnsTransport()..addInterface(_Iface('tcp'));
    final x = await RnsIdentity.generate();
    Future<RnsPacket> say() async => RnsPacket.parse((await RnsAnnounceBuilder
            .build(x, 'forgery', const ['y'],
                appData: Uint8List.fromList('X3ABCD'.codeUnits)))
        .pack())!;
    expect(await t.ingest(await say(), 'tcp'), isNotNull);
    expect(await t.ingest(await say(), 'tcp'), isNotNull);
  });
}
