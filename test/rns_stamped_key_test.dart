import 'dart:typed_data';

import 'package:reticulum/reticulum.dart';
import 'package:reticulum/src/services/reticulum/rns_stamped_key.dart';
import 'package:test/test.dart';

void main() {
  test('the walk gives the same public keys as X25519 itself', () async {
    final k0 = (await RnsCrypto.x25519Generate()).priv;
    final material = Uint8List(48);
    final pub0 = await RnsCrypto.x25519PublicFromPrivate(k0);
    var k = clampedScalar(k0);
    Uint8List b(BigInt v) {
      final o = Uint8List(32);
      for (var i = 0; i < 32; i++) {
        o[i] = ((v >> (8 * i)) & BigInt.from(0xff)).toInt();
      }
      return o;
    }
    final pub1 = await RnsCrypto.x25519PublicFromPrivate(b(k + BigInt.from(8)));
    // Cost 6: found within a few dozen steps; the walk's key must be real.
    final sw = Stopwatch()..start();
    final got = searchStampedKey(
        material, RnsStamps.targetBytes(6)!, k0, pub0, pub1)!;
    expect(await RnsCrypto.x25519PublicFromPrivate(got.priv), got.pub);
    expect(RnsStamps.valid(got.pub, 6, material), isTrue);
    // Speed: steps per second, for the record.
    final none = Uint8List(32);
    sw.reset();
    searchStampedKey(material, none, k0, pub0, pub1, maxRounds: 2000);
    // ignore: avoid_print
    print('2000 steps in ${sw.elapsedMilliseconds} ms');
  });
}
