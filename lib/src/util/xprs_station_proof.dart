/*
 * A station proving itself to a browser over a Reticulum link
 * (spec/API-HTTP.md, /xprs/prove): what the browser checks, in plain Dart so
 * it is tested on the VM and compiled into rns.js (web/rns_browser.dart).
 */
library;

import 'dart:convert';
import 'dart:typed_data';

import 'nostr_crypto.dart';
import 'xprs_crypto.dart';

/// A wire read as XPRS.md 4 writes it, the core's codec (XprsPacket.parse)
/// in small: the fields before `m:`, then the message, then `sig:` and
/// `via:` read off the end, each only in its own shape. A packet from
/// before that order (`sig:` and `via:` ahead of `m:`) reads too. The
/// message once was the rest of the line here, and every proof failed
/// once stations put `sig:` after it ("the session does not name this
/// link", 2026-12-10).
({List<String> head, String? m, String? sig, String? via}) _parts(String w) {
  final mi = w.indexOf(' m:');
  if (mi < 0) return (head: w.split(' '), m: null, sig: null, via: null);
  var text = w.substring(mi + 3);
  String? sig, via;
  final v = _viaTail.firstMatch(text);
  if (v != null) {
    via = v.group(1);
    text = text.substring(0, v.start);
  }
  final g = _sigTail.firstMatch(text);
  if (g != null) {
    sig = g.group(1);
    text = text.substring(0, g.start);
  }
  return (head: w.substring(0, mi).split(' '), m: text, sig: sig, via: via);
}

final RegExp _viaTail = RegExp(r' via:([A-Za-z0-9/-]+(?:,[A-Za-z0-9/-]+)*)$');
final RegExp _sigTail = RegExp(r' sig:(\S{40,})$');

/// A field of a wire, or null.
String? _field(String w, String k) {
  final p = _parts(w);
  if (k == 'm') return p.m;
  if (k == 'sig' && p.sig != null) return p.sig;
  if (k == 'via' && p.via != null) return p.via;
  for (final t in p.head) {
    if (t.startsWith('$k:')) return t.substring(k.length + 1);
  }
  return null;
}

/// What a signature covers: the wire without `sig:` and `via:`, the
/// message last (XPRS.md 5, 6.1; the core's xprsSignedText).
String _signedText(String w) {
  final p = _parts(w);
  final kept = p.head.where((t) => !t.startsWith('sig:') && !t.startsWith('via:'));
  return [...kept, if (p.m != null) 'm:${p.m}'].join(' ');
}

bool _sigOk(String w, Uint8List pub) {
  final s = _field(w, 'sig');
  if (s == null) return false;
  final sig = XprsCrypto.b85decode(s);
  if (sig == null || sig.length != 48) return false;
  final digest = NostrCrypto.sha256Bytes(Uint8List.fromList(utf8.encode(_signedText(w))));
  return XprsCrypto.verify(digest, sig, pub);
}

/// Check a station's /xprs/prove answer (JSON in, JSON out: `ok`, and `key`
/// and `nick`, or `why`) for [call], [nonce] and this link
/// (spec/API-HTTP.md): its callsign derives from `k:`, both wires are signed
/// with that key, and the session names this link and the nonce.
String xprsVerifyStationProof(String proofJson, String call, String nonce) {
  String no(String why) => jsonEncode({'ok': false, 'why': why});
  Map<String, dynamic> p;
  try {
    p = jsonDecode(proofJson) as Map<String, dynamic>;
  } catch (_) {
    return no('no proof');
  }
  final c = call.toUpperCase().split('-').first;
  final id = '${p['identity'] ?? ''}', sess = '${p['session'] ?? ''}', link = '${p['link'] ?? ''}';
  if (id.isEmpty || sess.isEmpty || link.isEmpty) return no('the station sent no proof');
  if ((_field(id, 'f') ?? '').toUpperCase().split('-').first != c) return no('the identity is not $c');
  final npub = _field(id, 'k');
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
  if ((_field(sess, 'f') ?? '').toUpperCase().split('-').first != c) return no('the session is not from $c');
  if (_field(sess, 'm') != '$link.$nonce') return no('the session does not name this link');
  if (!_sigOk(sess, pub)) return no('the session is not signed by $c');
  return jsonEncode({'ok': true, 'key': keyHex, 'nick': _field(id, 'nick')});
}

