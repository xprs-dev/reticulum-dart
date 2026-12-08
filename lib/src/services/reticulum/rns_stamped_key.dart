/*
 * Stamped link keys (Reticulum 1.6, Stamps.generate_stamped_key).
 *
 * A link request's stamp is its ephemeral X25519 public key: the request is
 * accepted when sha256(dest_hash + ephemeral_ed25519_pub + x25519_pub) meets
 * the destination's link cost. Finding one means trying thousands of keys.
 * A full scalar multiplication per try is far too slow in pure Dart, so the
 * search walks private keys k, k+8, k+16, ... and gets each public key from
 * the two before it by one x-only differential addition on the Montgomery
 * curve: x(P+Q) * x(P-Q) * (x(P) - x(Q))^2 = (x(P) x(Q) - 1)^2, with Q = 8B.
 * Steps of 8 keep the private key clamped (low three bits clear), as X25519
 * expects; the caller checks the result with the real X25519.
 */
import 'dart:typed_data';

import 'rns_crypto.dart';
import 'rns_stamps.dart';
import 'rns_stamps_work.dart';

final BigInt _p = (BigInt.one << 255) - BigInt.from(19);
final BigInt _a = BigInt.from(486662);

BigInt _le(Uint8List b) {
  var v = BigInt.zero;
  for (var i = b.length - 1; i >= 0; i--) {
    v = (v << 8) | BigInt.from(b[i]);
  }
  return v;
}

Uint8List _bytes32(BigInt v) {
  final out = Uint8List(32);
  var x = v;
  final m = BigInt.from(0xff);
  for (var i = 0; i < 32; i++) {
    out[i] = (x & m).toInt();
    x >>= 8;
  }
  return out;
}

/// x(2P) from x(P): (x^2 - 1)^2 / (4x(x^2 + A x + 1)).
BigInt _double(BigInt x) {
  final x2 = x * x % _p;
  final num = (x2 - BigInt.one) * (x2 - BigInt.one) % _p;
  final den = BigInt.from(4) * x % _p * ((x2 + _a * x + BigInt.one) % _p) % _p;
  return num * den.modInverse(_p) % _p;
}

/// x(8B), B the base point (x = 9).
final BigInt _x8 = _double(_double(_double(BigInt.from(9))));

/// A private key (clamped, little-endian) as the integer X25519 multiplies by.
BigInt clampedScalar(Uint8List priv) {
  final k = Uint8List.fromList(priv);
  k[0] &= 248;
  k[31] &= 127;
  k[31] |= 64;
  return _le(k);
}

/// The search: from private key [k0] with public keys [pub0] (= k0·B) and
/// [pub1] (= (k0+8)·B), the first key k0 + 8i whose public key, appended to
/// [material], hashes under [target]. Returns (private, public), or null
/// after [maxRounds] or when the walk would leave the clamped range.
({Uint8List priv, Uint8List pub})? searchStampedKey(Uint8List material,
    Uint8List target, Uint8List k0, Uint8List pub0, Uint8List pub1,
    {int maxRounds = 1 << 20}) {
  final top = BigInt.one << 255;
  var k = clampedScalar(k0);
  var xPrev = _le(pub0);
  var x = _le(pub1);
  if (RnsStamps.meets(material, pub0, target)) {
    return (priv: _bytes32(k), pub: Uint8List.fromList(pub0));
  }
  final eight = BigInt.from(8);
  k += eight;
  for (var i = 0; i < maxRounds; i++) {
    if (k >= top) return null;
    final pub = _bytes32(x);
    if (RnsStamps.meets(material, pub, target)) {
      return (priv: _bytes32(k), pub: pub);
    }
    // x(P + Q) with P = kB, Q = 8B, P - Q = (k-8)B.
    final num = (x * _x8 - BigInt.one) % _p;
    final d = (x - _x8) % _p;
    final den = xPrev * (d * d % _p) % _p;
    final next = num * num % _p * den.modInverse(_p) % _p;
    xPrev = x;
    x = next;
    k += eight;
  }
  return null;
}

/// An X25519 key pair whose public key, after [material] (dest hash +
/// ephemeral Ed25519 public key), meets [cost]: a stamped link request key.
/// Found off the UI isolate and checked with X25519 itself; null if none
/// turned up.
Future<({Uint8List priv, Uint8List pub})?> generateStampedKey(
    Uint8List material, double cost) async {
  final target = RnsStamps.targetBytes(cost);
  final first = await RnsCrypto.x25519Generate();
  if (target == null) return first;
  final k0 = _bytes32(clampedScalar(first.priv));
  final pub1 = await RnsCrypto.x25519PublicFromPrivate(
      _bytes32(clampedScalar(first.priv) + BigInt.from(8)));
  final pub0 = first.pub;
  final got = await stampWork(
      () => searchStampedKey(material, target, k0, pub0, pub1));
  if (got == null) return null;
  final check = await RnsCrypto.x25519PublicFromPrivate(got.priv);
  for (var i = 0; i < 32; i++) {
    if (check[i] != got.pub[i]) return null;
  }
  return got;
}
