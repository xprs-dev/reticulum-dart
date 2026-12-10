// What a browser checks when a station proves itself over a link
// (xprs.dev/in/, rns.js): the station's identity and a session naming this
// link and the browser's nonce, both signed with the callsign's key. Wires
// end `m:`, `sig:`, `via:` since 2026-12-08; the browser read `m:` as the
// rest of the line and refused every proof after that.
import 'dart:convert';
import 'dart:typed_data';

import 'package:reticulum/src/util/nostr_crypto.dart';
import 'package:reticulum/src/util/nostr_key_generator.dart';
import 'package:reticulum/src/util/xprs_crypto.dart';
import 'package:reticulum/src/util/xprs_station_proof.dart';
import 'package:test/test.dart';

void main() {
  final keys = NostrKeyGenerator.generateKeyPair();
  final pubHex = NostrCrypto.decodeNpub(keys.npub);
  final d = BigInt.parse(NostrCrypto.decodeNsec(keys.nsec), radix: 16);
  final call = 'X3${NostrCrypto.deriveCallsign(pubHex, length: 4)}';
  const link = 'a1b2c3d4e5f60718293a4b5c6d7e8f90';
  const nonce = '5f3c9a';

  String sig(String signed) => XprsCrypto.b85encode(XprsCrypto.sign(
      NostrCrypto.sha256Bytes(Uint8List.fromList(utf8.encode(signed))), d));

  // Signed text: the fields without sig:/via:, the message last.
  String newOrder(String head, String m, {String via = ''}) {
    final s = sig('$head m:$m');
    return '$head m:$m sig:$s${via.isEmpty ? '' : ' via:$via'}';
  }

  String oldOrder(String head, String m) => '$head sig:${sig('$head m:$m')} m:$m';

  String proof(String identity, String session) => jsonEncode(
      {'identity': identity, 'session': session, 'link': link});

  final idHead = 't:identity f:$call ts:2026-12-10_17:32:54 k:${keys.npub}';
  final sHead = 't:session f:$call ts:2026-12-10_17:40:00';

  Map<String, dynamic> check(String p) =>
      jsonDecode(xprsVerifyStationProof(p, call, nonce)) as Map<String, dynamic>;

  test('wires in the current order (m:, sig:, via:) prove the station', () {
    final r = check(proof(newOrder(idHead, '-'),
        newOrder(sHead, '$link.$nonce', via: 'X3N5K5')));
    expect(r['ok'], isTrue, reason: '${r['why']}');
    expect(r['key'], pubHex);
  });

  test('wires in the order before 2026-12-08 still do', () {
    final r = check(proof(oldOrder(idHead, '-'), oldOrder(sHead, '$link.$nonce')));
    expect(r['ok'], isTrue, reason: '${r['why']}');
  });

  test('a message that only mentions sig: is still the message', () {
    final r = check(proof(newOrder(idHead, 'about sig:short'),
        newOrder(sHead, '$link.$nonce')));
    expect(r['ok'], isTrue, reason: '${r['why']}');
  });

  test('another link, another nonce or a changed word is refused', () {
    expect(check(proof(newOrder(idHead, '-'), newOrder(sHead, 'ffff.$nonce')))['why'],
        'the session does not name this link');
    final forged = newOrder(sHead, '$link.$nonce').replaceFirst('17:40:00', '17:41:00');
    expect(check(proof(newOrder(idHead, '-'), forged))['why'],
        'the session is not signed by $call');
    expect(check('{}')['ok'], isFalse);
  });
}
