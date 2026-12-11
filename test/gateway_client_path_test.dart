/*
 * A browser behind a gateway opening a link to a station that is not the
 * gateway's own: it asks for the path, and its link request must wait for the
 * answer and go THROUGH the gateway (HEADER_2, the gateway's transport id).
 * It used to leave at once with no next hop, as if the station were on the
 * browser's own wire, and the gateway dropped it (2026-12-11, xprs.dev/<x1>).
 */
import 'dart:async';
import 'dart:typed_data';

import 'package:reticulum/reticulum.dart';
import 'package:test/test.dart';

void main() {
  test('a link to another station waits for the path and goes through the gateway',
      () async {
    final station = await RnsIdentity.generate();
    final gatewayId = Uint8List.fromList(List.generate(16, (i) => 0xa0 + i));
    final dest = RnsDestination.hash(station, 'xprs', ['wapp']);
    final announce = await RnsAnnounceBuilder.build(station, 'xprs', ['wapp']);
    // What the gateway answers a path request with: the station's announce,
    // replayed with its own transport id, a moment after the ask.
    final answer = RnsPacket(
      destHash: announce.destHash,
      data: announce.data,
      headerType: RnsHeaderType.header2,
      transportType: RnsTransportType.transport,
      destType: RnsDestType.single,
      packetType: RnsPacketType.announce,
      context: RnsContext.pathResponse,
      transportId: gatewayId,
      hops: 1,
    );
    late RnsGatewayClient gw;
    final linkRequests = <RnsPacket>[];
    final sent = Completer<void>();
    gw = RnsGatewayClient((frame) {
      final p = RnsPacket.parse(frame);
      if (p == null) return;
      if (p.packetType == RnsPacketType.linkRequest) {
        linkRequests.add(p);
        if (!sent.isCompleted) sent.complete();
      }
      if (p.packetType == RnsPacketType.data &&
          p.destType == RnsDestType.plain) {
        Timer(const Duration(milliseconds: 300),
            () => gw.onFrame(answer.pack()));
      }
    });
    final c = gw.client(RnsIdentity.fromPublicKey(station.getPublicKey()));
    // Nobody proves it here; what matters is the request that went out.
    unawaited(c.open(timeout: const Duration(seconds: 2)));
    await sent.future.timeout(const Duration(seconds: 2));
    expect(linkRequests, hasLength(1));
    final lr = linkRequests.single;
    expect(lr.destHash, dest);
    expect(lr.headerType, RnsHeaderType.header2);
    expect(lr.transportId, gatewayId);
  });
}
