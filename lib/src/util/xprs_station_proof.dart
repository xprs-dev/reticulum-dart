/*
 * A station proving itself to a browser over a Reticulum link
 * (spec/API-HTTP.md, /xprs/prove): what the browser checks, in plain Dart so
 * it is tested on the VM and compiled into rns.js (web/rns_browser.dart).
 * The wires come read: the page reads packets with its own codec
 * (portal page/xprs_packet.js), and this checks keys and signatures only.
 */
library;

import 'dart:convert';
import 'dart:typed_data';

import 'nostr_crypto.dart';
import 'xprs_crypto.dart';

/// One wire of a proof as the caller's codec read it (XPRS.md 4): its
/// fields, `signed` (the wire without `sig:` and `via:`, XPRS.md 5 and 6.1)
/// and `sig`. Nothing here reads a wire: the page reads it with its packet
/// codec (xpParse, xpCanon), Dart with XprsPacket.
Map<String, dynamic> _wire(Object? o) => o is Map<String, dynamic> ? o : const {};

String? _str(Map<String, dynamic> w, String k) => w[k] is String ? w[k] as String : null;

bool _sigOk(Map<String, dynamic> w, Uint8List pub) {
  final s = _str(w, 'sig'), text = _str(w, 'signed');
  if (s == null || text == null) return false;
  final sig = XprsCrypto.b85decode(s);
  if (sig == null || sig.length != 48) return false;
  final digest = NostrCrypto.sha256Bytes(Uint8List.fromList(utf8.encode(text)));
  return XprsCrypto.verify(digest, sig, pub);
}

/// Check a station's /xprs/prove answer for [call], [nonce] and this link
/// (spec/API-HTTP.md), given as its two wires already read (JSON in:
/// `{link, identity: {f, k, nick, signed, sig}, session: {f, m, signed,
/// sig}}`; JSON out: `ok`, and `key` and `nick`, or `why`): the callsign
/// derives from `k:`, both wires are signed with that key, and the session
/// names this link and the nonce.
String xprsVerifyStationProof(String proofJson, String call, String nonce) {
  String no(String why) => jsonEncode({'ok': false, 'why': why});
  Map<String, dynamic> p;
  try {
    p = jsonDecode(proofJson) as Map<String, dynamic>;
  } catch (_) {
    return no('no proof');
  }
  final c = call.toUpperCase().split('-').first;
  final id = _wire(p['identity']), sess = _wire(p['session']), link = '${p['link'] ?? ''}';
  if (id.isEmpty || sess.isEmpty || link.isEmpty) return no('the station sent no proof');
  if ((_str(id, 'f') ?? '').toUpperCase().split('-').first != c) return no('the identity is not $c');
  final npub = _str(id, 'k');
  if (npub == null) return no('the identity carries no key');
  String keyHex;
  try {
    keyHex = NostrCrypto.decodeNpub(npub);
  } catch (_) {
    return no('the key is not an npub');
  }
  if (c.length < 4 || NostrCrypto.deriveCallsign(keyHex, length: c.length - 2) != c.substring(2)) {
    return no('$c is not derived from that key');
  }
  final pub = Uint8List.fromList(List.generate(32, (i) => int.parse(keyHex.substring(2 * i, 2 * i + 2), radix: 16)));
  if (!_sigOk(id, pub)) return no('the identity is not signed by its key');
  if ((_str(sess, 'f') ?? '').toUpperCase().split('-').first != c) return no('the session is not from $c');
  if (_str(sess, 'm') != '$link.$nonce') return no('the session does not name this link');
  if (!_sigOk(sess, pub)) return no('the session is not signed by $c');
  return jsonEncode({'ok': true, 'key': keyHex, 'nick': _str(id, 'nick')});
}

