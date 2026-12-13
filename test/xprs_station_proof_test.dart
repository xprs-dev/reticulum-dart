// What a browser checks when a station proves itself over a link
// (xprs.dev/in/, rns.js): the station's identity and a session naming this
// link and the browser's nonce, both signed with the callsign's key. The
// wires come already read by the page's packet codec (or the core's
// XprsPacket): reading them in the order XPRS.md 4 writes is the codecs'
// job, tested there.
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

  // One wire as a codec hands it over: its fields, the signed text and sig.
  Map<String, String> wire(Map<String, String> fields, String m) {
    final signed = '${fields.entries.map((e) => '${e.key}:${e.value}').join(' ')} m:$m';
    return {...fields, 'm': m, 'signed': signed, 'sig': sig(signed)};
  }

  String proof(Map<String, String> identity, Map<String, String> session) =>
      jsonEncode({'identity': identity, 'session': session, 'link': link});

  final id = wire({'t': 'identity', 'f': call, 'ts': '2026-12-10_17:32:54', 'k': keys.npub, 'nick': 'n5'}, '-');
  Map<String, String> session(String m) =>
      wire({'t': 'session', 'f': call, 'ts': '2026-12-10_17:40:00'}, m);

  Map<String, dynamic> check(String p, [String? c]) =>
      jsonDecode(xprsVerifyStationProof(p, c ?? call, nonce)) as Map<String, dynamic>;

  test('a signed identity and a session naming this link prove the station', () {
    final r = check(proof(id, session('$link.$nonce')));
    expect(r['ok'], isTrue, reason: '${r['why']}');
    expect(r['key'], pubHex);
    expect(r['nick'], 'n5');
  });

  test('another link, another nonce or a changed word is refused', () {
    expect(check(proof(id, session('ffff.$nonce')))['why'], 'the session does not name this link');
    final forged = {...session('$link.$nonce')};
    forged['signed'] = forged['signed']!.replaceFirst('17:40:00', '17:41:00');
    expect(check(proof(id, forged))['why'], 'the session is not signed by $call');
    expect(check('{}')['ok'], isFalse);
    expect(check('not json')['why'], 'no proof');
  });

  test('a callsign the key does not derive is refused', () {
    expect(check(proof(id, session('$link.$nonce')), 'X3ZZZZ')['why'], 'the identity is not X3ZZZZ');
  });
}
