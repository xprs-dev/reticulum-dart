/*
 * NIP-49 -- a NOSTR private key sealed under a password, as one text that
 * begins with `ncryptsec1`.
 *
 *   key   = scrypt(password, salt, N = 2^logN, r = 8, p = 1), 32 bytes
 *   box   = XChaCha20-Poly1305(key, nonce, the 32 bytes of the private key,
 *           associated data = the one byte that says how the key was handled)
 *   text  = bech32("ncryptsec", 0x02 | logN | salt 16 | nonce 24 | that byte | box 48)
 *
 * A wrong password does not open the box, so nothing has to be compared.
 * scrypt is slow and takes 128 * 2^logN bytes of memory by design: call
 * [seal] and [open] off the isolate that serves people.
 *
 * The password is taken as its UTF-8 bytes. NIP-49 asks for NFKC first; a
 * caller with more than ASCII normalises before it calls.
 */
import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:bech32/bech32.dart';
import 'package:cryptography/cryptography.dart';
import 'package:pointycastle/export.dart' show Scrypt, ScryptParameters;

class Nip49 {
  static const String hrp = 'ncryptsec';
  static const int version = 0x02;

  /// 2^16 rounds and 64 MB: what NIP-49 names for a key that is kept.
  static const int defaultLogN = 16;

  /// Not known whether the key was ever handled in the clear.
  static const int handlingUnknown = 0x02;

  static const int _textMax = 400;

  static Uint8List slowKey(String password, Uint8List salt, int logN) {
    final d = Scrypt()..init(ScryptParameters(1 << logN, 8, 1, 32, salt));
    return d.process(Uint8List.fromList(utf8.encode(password)));
  }

  /// [privateKey] (32 bytes) sealed under [password].
  static Future<String> seal(Uint8List privateKey, String password,
      {int logN = defaultLogN, int handling = handlingUnknown}) async {
    if (privateKey.length != 32) throw ArgumentError('not a private key');
    final rnd = Random.secure();
    Uint8List random(int n) =>
        Uint8List.fromList([for (var i = 0; i < n; i++) rnd.nextInt(256)]);
    final salt = random(16), nonce = random(24);
    final box = await Xchacha20.poly1305Aead().encrypt(privateKey,
        secretKey: SecretKey(slowKey(password, salt, logN)),
        nonce: nonce,
        aad: [handling]);
    final raw = Uint8List.fromList([
      version, logN, ...salt, ...nonce, handling, //
      ...box.cipherText, ...box.mac.bytes,
    ]);
    return const Bech32Codec()
        .encode(Bech32(hrp, _bits(raw, 8, 5, true)), _textMax);
  }

  /// The private key in [text] when one of [passwords] opens it, with the
  /// place of that password in the list; null when none does or [text] is no
  /// sealed key. Every password costs one slow key.
  static Future<(Uint8List, int)?> open(
      String text, List<String> passwords) async {
    final Uint8List raw;
    try {
      final b = const Bech32Codec().decode(text.trim().toLowerCase(), _textMax);
      if (b.hrp != hrp) return null;
      raw = _bits(Uint8List.fromList(b.data), 5, 8, false);
    } catch (_) {
      return null;
    }
    if (raw.length != 91 || raw[0] != version || raw[1] < 1 || raw[1] > 22) {
      return null;
    }
    final salt = raw.sublist(2, 18), nonce = raw.sublist(18, 42);
    final box =
        SecretBox(raw.sublist(43, 75), nonce: nonce, mac: Mac(raw.sublist(75)));
    final aead = Xchacha20.poly1305Aead();
    for (var i = 0; i < passwords.length; i++) {
      try {
        final clear = await aead.decrypt(box,
            secretKey: SecretKey(slowKey(passwords[i], salt, raw[1])),
            aad: [raw[42]]);
        return (Uint8List.fromList(clear), i);
      } on SecretBoxAuthenticationError {
        // Not this one.
      }
    }
    return null;
  }

  /// The work [open] does for [tries] wrong passwords, on nothing: for an
  /// answer that takes as long whether or not there was anything to open.
  static void spend(int tries, {int logN = defaultLogN}) {
    final salt = Uint8List(16);
    for (var i = 0; i < tries; i++) {
      slowKey('$i', salt, logN);
    }
  }

  static Uint8List _bits(Uint8List data, int from, int to, bool pad) {
    var acc = 0, bits = 0;
    final out = <int>[];
    final maxv = (1 << to) - 1;
    for (final v in data) {
      acc = (acc << from) | v;
      bits += from;
      while (bits >= to) {
        bits -= to;
        out.add((acc >> bits) & maxv);
      }
      acc &= (1 << bits) - 1;
    }
    if (pad) {
      if (bits > 0) out.add((acc << (to - bits)) & maxv);
    } else if (bits >= from || ((acc << (to - bits)) & maxv) != 0) {
      throw const FormatException('bad padding');
    }
    return Uint8List.fromList(out);
  }
}
