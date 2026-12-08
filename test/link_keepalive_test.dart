/*
 * Keepalives as Reticulum sends them: unencrypted, 0xFF from the initiator,
 * 0xFE from the responder. A Python initiator closes an idle link as stale
 * when no 0xFE comes back.
 */

import 'package:reticulum/reticulum.dart';
import 'package:test/test.dart';

void main() {
  test('a responder answers the initiator keepalive, once in 5 s', () async {
    final server = await RnsIdentity.generate();
    final a = await RnsLink.initiator(server, 'ka', const ['x']);
    final req = RnsPacket.parse(a.buildRequest().pack())!;
    final b = await RnsLink.responder(server, req);
    final proof = await b.buildProof();
    final rtt = await a.handleProof(RnsPacket.parse(proof.pack())!);
    b.handleRtt(RnsPacket.parse(rtt!.pack())!);
    expect(b.status, RnsLinkStatus.active);

    final ka = RnsPacket.parse(a.keepalivePacket().pack())!;
    expect(ka.data, [0xFF], reason: 'plaintext, as Python sends it');
    expect(ka.context, RnsContext.keepalive);
    final answer = RnsLink.keepaliveAnswer(ka);
    expect(answer, isNotNull);
    expect(answer!.data, [0xFE]);
    expect(answer.destHash, a.linkId);
    expect(RnsLink.keepaliveAnswer(ka), isNull, reason: 'rate limited');
    expect(RnsLink.keepaliveAnswer(RnsPacket.parse(answer.pack())!), isNull,
        reason: 'an answer is never answered');
  });

  test('a link this node did not answer gets no keepalive answer', () async {
    final server = await RnsIdentity.generate();
    final a = await RnsLink.initiator(server, 'ka', const ['y']);
    a.buildRequest();
    expect(RnsLink.keepaliveAnswer(a.keepalivePacket()), isNull);
  });
}
