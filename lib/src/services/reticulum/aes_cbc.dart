/*
 * AES in CBC mode over whole blocks, for the bytes of files, and in counter
 * mode for the packets of a direct lane (aes_gcm_io.dart).
 *
 * Plain Dart with the usual tables (FIPS 197, the four round tables), one
 * loop over 32-bit words. The general cipher of pointycastle does the same
 * through an object per block and a view per word, and most of the time a
 * phone spent on a download was in it (performance.md 8.58). What it gives
 * is compared with pointycastle's in test/aes_cbc_test.dart.
 */
import 'dart:typed_data';

final Uint8List _s = Uint8List(256), _si = Uint8List(256);
final Uint32List _e0 = Uint32List(256), _e1 = Uint32List(256);
final Uint32List _e2 = Uint32List(256), _e3 = Uint32List(256);
final Uint32List _d0 = Uint32List(256), _d1 = Uint32List(256);
final Uint32List _d2 = Uint32List(256), _d3 = Uint32List(256);
final bool _ready = _tables();

bool _tables() {
  // Powers of 3 in GF(2^8), and their logarithms.
  final exp = Uint8List(512), log = Uint8List(256);
  var x = 1;
  for (var i = 0; i < 255; i++) {
    exp[i] = x;
    exp[i + 255] = x;
    log[x] = i;
    x ^= (x << 1) ^ (x & 0x80 != 0 ? 0x11B : 0);
    x &= 0xFF;
  }
  int mul(int a, int b) => a == 0 || b == 0 ? 0 : exp[log[a] + log[b]];
  int ror8(int w) => (w >> 8) | ((w & 0xFF) << 24);
  for (var i = 0; i < 256; i++) {
    final inv = i == 0 ? 0 : exp[255 - log[i]];
    var s = inv;
    for (var r = 1; r < 5; r++) {
      s ^= ((inv << r) | (inv >> (8 - r))) & 0xFF;
    }
    s ^= 0x63;
    _s[i] = s;
    _si[s] = i;
  }
  for (var i = 0; i < 256; i++) {
    final s = _s[i];
    var w = mul(s, 2) << 24 | s << 16 | s << 8 | mul(s, 3);
    _e0[i] = w;
    _e1[i] = w = ror8(w);
    _e2[i] = w = ror8(w);
    _e3[i] = ror8(w);
    final v = _si[i];
    w = mul(v, 14) << 24 | mul(v, 9) << 16 | mul(v, 13) << 8 | mul(v, 11);
    _d0[i] = w;
    _d1[i] = w = ror8(w);
    _d2[i] = w = ror8(w);
    _d3[i] = ror8(w);
  }
  return true;
}

/// The round keys of an AES key (16 or 32 bytes). Kept by who uses it:
/// making them is as much work as two blocks.
class AesCbcKey {
  AesCbcKey(Uint8List key) : _enc = _expand(key);
  final Uint32List _enc;
  late final int _rounds = _enc.length ~/ 4 - 1;
  late final Uint32List _dec = _invert(_enc);

  static Uint32List _expand(Uint8List k) {
    final n = k.length ~/ 4; // words of key: 4 or 8
    if ((k.length != 32 && k.length != 16) || !_ready) {
      throw ArgumentError('an AES key is 16 or 32 bytes');
    }
    final w = Uint32List(4 * (n + 7));
    for (var i = 0; i < n; i++) {
      w[i] = k[4 * i] << 24 | k[4 * i + 1] << 16 | k[4 * i + 2] << 8 | k[4 * i + 3];
    }
    int sub(int t) =>
        _s[t >> 24] << 24 |
        _s[t >> 16 & 0xFF] << 16 |
        _s[t >> 8 & 0xFF] << 8 |
        _s[t & 0xFF];
    var rcon = 1;
    for (var i = n; i < w.length; i++) {
      var t = w[i - 1];
      if (i % n == 0) {
        t = sub((t << 8 & 0xFFFFFFFF) | t >> 24) ^ (rcon << 24);
        rcon = rcon << 1 ^ (rcon & 0x80 != 0 ? 0x11B : 0);
      } else if (n == 8 && i % n == 4) {
        t = sub(t);
      }
      w[i] = w[i - n] ^ t;
    }
    return w;
  }

  static Uint32List _invert(Uint32List e) {
    final rounds = e.length ~/ 4 - 1;
    final d = Uint32List(e.length);
    for (var r = 0; r <= rounds; r++) {
      for (var c = 0; c < 4; c++) {
        final t = e[4 * (rounds - r) + c];
        d[4 * r + c] = r == 0 || r == rounds
            ? t
            : _d0[_s[t >> 24]] ^
                _d1[_s[t >> 16 & 0xFF]] ^
                _d2[_s[t >> 8 & 0xFF]] ^
                _d3[_s[t & 0xFF]];
      }
    }
    return d;
  }

  /// [data] in whole blocks.
  Uint8List encrypt(Uint8List iv, Uint8List data) {
    final last = 4 * _rounds;
    final out = Uint8List(data.length);
    final i = ByteData.sublistView(data), o = ByteData.sublistView(out);
    final v = ByteData.sublistView(iv), k = _enc, s = _s;
    final e0 = _e0, e1 = _e1, e2 = _e2, e3 = _e3;
    var p0 = v.getUint32(0), p1 = v.getUint32(4);
    var p2 = v.getUint32(8), p3 = v.getUint32(12);
    for (var at = 0; at < data.length; at += 16) {
      var a = i.getUint32(at) ^ p0 ^ k[0], b = i.getUint32(at + 4) ^ p1 ^ k[1];
      var c = i.getUint32(at + 8) ^ p2 ^ k[2], d = i.getUint32(at + 12) ^ p3 ^ k[3];
      var n = 4;
      for (; n < last; n += 4) {
        final a1 = e0[a >> 24] ^ e1[b >> 16 & 255] ^ e2[c >> 8 & 255] ^ e3[d & 255] ^ k[n];
        final b1 = e0[b >> 24] ^ e1[c >> 16 & 255] ^ e2[d >> 8 & 255] ^ e3[a & 255] ^ k[n + 1];
        final c1 = e0[c >> 24] ^ e1[d >> 16 & 255] ^ e2[a >> 8 & 255] ^ e3[b & 255] ^ k[n + 2];
        d = e0[d >> 24] ^ e1[a >> 16 & 255] ^ e2[b >> 8 & 255] ^ e3[c & 255] ^ k[n + 3];
        a = a1;
        b = b1;
        c = c1;
      }
      p0 = (s[a >> 24] << 24 | s[b >> 16 & 255] << 16 | s[c >> 8 & 255] << 8 | s[d & 255]) ^ k[n];
      p1 = (s[b >> 24] << 24 | s[c >> 16 & 255] << 16 | s[d >> 8 & 255] << 8 | s[a & 255]) ^ k[n + 1];
      p2 = (s[c >> 24] << 24 | s[d >> 16 & 255] << 16 | s[a >> 8 & 255] << 8 | s[b & 255]) ^ k[n + 2];
      p3 = (s[d >> 24] << 24 | s[a >> 16 & 255] << 16 | s[b >> 8 & 255] << 8 | s[c & 255]) ^ k[n + 3];
      o
        ..setUint32(at, p0)
        ..setUint32(at + 4, p1)
        ..setUint32(at + 8, p2)
        ..setUint32(at + 12, p3);
    }
    return out;
  }

  Uint8List decrypt(Uint8List iv, Uint8List data) {
    final last = 4 * _rounds;
    final out = Uint8List(data.length);
    final i = ByteData.sublistView(data), o = ByteData.sublistView(out);
    final v = ByteData.sublistView(iv), k = _dec, s = _si;
    final d0 = _d0, d1 = _d1, d2 = _d2, d3 = _d3;
    var p0 = v.getUint32(0), p1 = v.getUint32(4);
    var p2 = v.getUint32(8), p3 = v.getUint32(12);
    for (var at = 0; at < data.length; at += 16) {
      final q0 = i.getUint32(at), q1 = i.getUint32(at + 4);
      final q2 = i.getUint32(at + 8), q3 = i.getUint32(at + 12);
      var a = q0 ^ k[0], b = q1 ^ k[1], c = q2 ^ k[2], d = q3 ^ k[3];
      var n = 4;
      for (; n < last; n += 4) {
        final a1 = d0[a >> 24] ^ d1[d >> 16 & 255] ^ d2[c >> 8 & 255] ^ d3[b & 255] ^ k[n];
        final b1 = d0[b >> 24] ^ d1[a >> 16 & 255] ^ d2[d >> 8 & 255] ^ d3[c & 255] ^ k[n + 1];
        final c1 = d0[c >> 24] ^ d1[b >> 16 & 255] ^ d2[a >> 8 & 255] ^ d3[d & 255] ^ k[n + 2];
        d = d0[d >> 24] ^ d1[c >> 16 & 255] ^ d2[b >> 8 & 255] ^ d3[a & 255] ^ k[n + 3];
        a = a1;
        b = b1;
        c = c1;
      }
      o
        ..setUint32(at, (s[a >> 24] << 24 | s[d >> 16 & 255] << 16 | s[c >> 8 & 255] << 8 | s[b & 255]) ^ k[n] ^ p0)
        ..setUint32(at + 4, (s[b >> 24] << 24 | s[a >> 16 & 255] << 16 | s[d >> 8 & 255] << 8 | s[c & 255]) ^ k[n + 1] ^ p1)
        ..setUint32(at + 8, (s[c >> 24] << 24 | s[b >> 16 & 255] << 16 | s[a >> 8 & 255] << 8 | s[d & 255]) ^ k[n + 2] ^ p2)
        ..setUint32(at + 12, (s[d >> 24] << 24 | s[c >> 16 & 255] << 16 | s[b >> 8 & 255] << 8 | s[a & 255]) ^ k[n + 3] ^ p3);
      p0 = q0;
      p1 = q1;
      p2 = q2;
      p3 = q3;
    }
    return out;
  }

  /// Counter mode (GCM's): the block [c0] [c1] [c2] [count], count going up,
  /// is encrypted and laid over [data], whatever its length.
  Uint8List counter(int c0, int c1, int c2, int count, Uint8List data) {
    final last = 4 * _rounds;
    final full = data.length & ~15;
    final out = Uint8List(data.length);
    final i = ByteData.sublistView(data), o = ByteData.sublistView(out);
    final k = _enc, s = _s;
    final e0 = _e0, e1 = _e1, e2 = _e2, e3 = _e3;
    final k0 = c0 ^ k[0], k1 = c1 ^ k[1], k2 = c2 ^ k[2], k3 = k[3];
    for (var at = 0; at < data.length; at += 16) {
      var a = k0, b = k1, c = k2, d = count ^ k3;
      count = (count + 1) & 0xFFFFFFFF;
      var n = 4;
      for (; n < last; n += 4) {
        final a1 = e0[a >> 24] ^ e1[b >> 16 & 255] ^ e2[c >> 8 & 255] ^ e3[d & 255] ^ k[n];
        final b1 = e0[b >> 24] ^ e1[c >> 16 & 255] ^ e2[d >> 8 & 255] ^ e3[a & 255] ^ k[n + 1];
        final c1 = e0[c >> 24] ^ e1[d >> 16 & 255] ^ e2[a >> 8 & 255] ^ e3[b & 255] ^ k[n + 2];
        d = e0[d >> 24] ^ e1[a >> 16 & 255] ^ e2[b >> 8 & 255] ^ e3[c & 255] ^ k[n + 3];
        a = a1;
        b = b1;
        c = c1;
      }
      final w0 = (s[a >> 24] << 24 | s[b >> 16 & 255] << 16 | s[c >> 8 & 255] << 8 | s[d & 255]) ^ k[n];
      final w1 = (s[b >> 24] << 24 | s[c >> 16 & 255] << 16 | s[d >> 8 & 255] << 8 | s[a & 255]) ^ k[n + 1];
      final w2 = (s[c >> 24] << 24 | s[d >> 16 & 255] << 16 | s[a >> 8 & 255] << 8 | s[b & 255]) ^ k[n + 2];
      final w3 = (s[d >> 24] << 24 | s[a >> 16 & 255] << 16 | s[b >> 8 & 255] << 8 | s[c & 255]) ^ k[n + 3];
      if (at < full) {
        o
          ..setUint32(at, i.getUint32(at) ^ w0)
          ..setUint32(at + 4, i.getUint32(at + 4) ^ w1)
          ..setUint32(at + 8, i.getUint32(at + 8) ^ w2)
          ..setUint32(at + 12, i.getUint32(at + 12) ^ w3);
      } else {
        final w = [w0, w1, w2, w3];
        for (var x = at; x < data.length; x++) {
          final y = x - at;
          out[x] = data[x] ^ (w[y >> 2] >> (24 - 8 * (y & 3)) & 255);
        }
      }
    }
    return out;
  }
}
