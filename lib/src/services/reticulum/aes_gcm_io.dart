/*
 * AES-GCM (NIST SP 800-38D) for the packets of a direct lane.
 *
 * The WebRTC library takes OpenSSL where it finds one, and a phone has none
 * it may use: there it fell back to a general cipher that took most of a
 * core at half a megabyte a second. This one is AES by table
 * (aes_cbc.dart) and the hash by a table of 256 for each key. Checked in
 * test/aes_gcm_test.dart against the standard's vectors and the other one.
 *
 * It counts in 64 bits, which a browser's JavaScript has not: io only.
 */
import 'dart:typed_data';

import 'package:webrtc_dart/cipher.dart';

import 'aes_cbc.dart';

/// What eight bits shifted out at the end bring back in at the top.
final Int64List _back = () {
  final r = Int64List(256);
  for (var i = 0; i < 256; i++) {
    var hi = 0, lo = i;
    for (var b = 0; b < 8; b++) {
      final out = lo & 1;
      lo = lo >>> 1 | hi << 63;
      hi = hi >>> 1;
      if (out != 0) hi ^= 0xE1 << 56;
    }
    r[i] = hi;
  }
  return r;
}();

class AesGcmKey {
  AesGcmKey(Uint8List key) : _aes = AesCbcKey(key) {
    final h = ByteData.sublistView(_aes.counter(0, 0, 0, 0, Uint8List(16)));
    var hi = h.getInt64(0), lo = h.getInt64(8);
    for (var i = 128; i > 0; i >>= 1) {
      _hi[i] = hi;
      _lo[i] = lo;
      final out = lo & 1;
      lo = lo >>> 1 | hi << 63;
      hi = hi >>> 1;
      if (out != 0) hi ^= 0xE1 << 56;
    }
    for (var i = 2; i < 256; i <<= 1) {
      for (var j = 1; j < i; j++) {
        _hi[i + j] = _hi[i] ^ _hi[j];
        _lo[i + j] = _lo[i] ^ _lo[j];
      }
    }
  }
  final AesCbcKey _aes;
  final Int64List _hi = Int64List(256), _lo = Int64List(256);

  /// The tag over [aad] and [sealed], 16 bytes.
  Uint8List _tag(ByteData nonce, Uint8List aad, Uint8List sealed) {
    final th = _hi, tl = _lo, back = _back;
    var hi = 0, lo = 0;
    void mix(int xh, int xl) {
      final h = hi ^ xh, l = lo ^ xl;
      var zh = 0, zl = 0;
      for (var s = 0; s < 64; s += 8) {
        final r = back[zl & 255], b = l >>> s & 255;
        zl = (zl >>> 8 | zh << 56) ^ tl[b];
        zh = zh >>> 8 ^ r ^ th[b];
      }
      for (var s = 0; s < 64; s += 8) {
        final r = back[zl & 255], b = h >>> s & 255;
        zl = (zl >>> 8 | zh << 56) ^ tl[b];
        zh = zh >>> 8 ^ r ^ th[b];
      }
      hi = zh;
      lo = zl;
    }

    void all(Uint8List d) {
      final v = ByteData.sublistView(d), full = d.length & ~15;
      for (var i = 0; i < full; i += 16) {
        mix(v.getInt64(i), v.getInt64(i + 8));
      }
      if (full < d.length) {
        final rest = Uint8List(16)..setRange(0, d.length - full, d, full);
        final w = ByteData.sublistView(rest);
        mix(w.getInt64(0), w.getInt64(8));
      }
    }

    all(aad);
    all(sealed);
    mix(aad.length * 8, sealed.length * 8);
    final t = Uint8List(16);
    ByteData.sublistView(t)
      ..setInt64(0, hi)
      ..setInt64(8, lo);
    return _aes.counter(nonce.getUint32(0), nonce.getUint32(4),
        nonce.getUint32(8), 1, t);
  }

  /// [data] sealed, its tag behind it. [nonce]: 12 bytes.
  Uint8List seal(Uint8List nonce, Uint8List aad, Uint8List data) {
    final n = _nonce(nonce);
    final c = _aes.counter(n.getUint32(0), n.getUint32(4), n.getUint32(8), 2, data);
    return Uint8List(c.length + 16)
      ..setRange(0, c.length, c)
      ..setRange(c.length, c.length + 16, _tag(n, aad, c));
  }

  /// The bytes, or null when the tag is not theirs.
  Uint8List? open(Uint8List nonce, Uint8List aad, Uint8List sealed) {
    if (sealed.length < 16) return null;
    final n = _nonce(nonce), end = sealed.length - 16;
    final c = Uint8List.sublistView(sealed, 0, end);
    final t = _tag(n, aad, c);
    var wrong = 0;
    for (var i = 0; i < 16; i++) {
      wrong |= t[i] ^ sealed[end + i];
    }
    if (wrong != 0) return null;
    return _aes.counter(n.getUint32(0), n.getUint32(4), n.getUint32(8), 2, c);
  }

  static ByteData _nonce(Uint8List n) => n.length == 12
      ? ByteData.sublistView(n)
      : throw ArgumentError('a GCM nonce here is 12 bytes');
}

/// For the WebRTC library (its CryptoConfig.custom).
class TableAesGcm implements AesGcmCipher {
  final List<(Uint8List, AesGcmKey)> _keys = [];

  AesGcmKey _of(Uint8List key) {
    for (final k in _keys) {
      if (_same(k.$1, key)) return k.$2;
    }
    if (_keys.length >= 32) _keys.removeAt(0);
    final k = AesGcmKey(key);
    _keys.add((Uint8List.fromList(key), k));
    return k;
  }

  static bool _same(Uint8List a, Uint8List b) {
    if (a.length != b.length) return false;
    for (var i = 0; i < a.length; i++) {
      if (a[i] != b[i]) return false;
    }
    return true;
  }

  @override
  Future<Uint8List> encrypt(
          {required Uint8List key,
          required Uint8List nonce,
          required Uint8List plaintext,
          required Uint8List aad}) async =>
      _of(key).seal(nonce, aad, plaintext);

  @override
  Future<Uint8List> decrypt(
          {required Uint8List key,
          required Uint8List nonce,
          required Uint8List ciphertext,
          required Uint8List aad}) async =>
      _of(key).open(nonce, aad, ciphertext) ??
      (throw StateError('AES-GCM: the tag does not fit'));

  @override
  void dispose() => _keys.clear();
}
