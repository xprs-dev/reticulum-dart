// The long-term secret with a peer is worked out on the crypto worker and then
// found in this isolate's cache, the same bytes as worked out here.
import 'dart:typed_data';

import 'package:reticulum/reticulum.dart';
import 'package:reticulum/src/services/reticulum/rns_crypto.dart';
import 'package:test/test.dart';

Uint8List _pub(BigInt d) => XprsCrypto.publicKeyXOnly(d);

void main() {
  test('primed for two callers at once, and for two scalars with one peer', () async {
    final a = BigInt.from(1234567891), b = BigInt.from(987654321), peer = BigInt.from(55555);
    final pub = _pub(peer);
    expect(XprsCrypto.hasShared(a, pub), isFalse);
    expect(
        await Future.wait([
          RnsCrypto.xprsPrime(a, pub),
          RnsCrypto.xprsPrime(a, pub),
          RnsCrypto.xprsPrime(b, pub),
        ]),
        [true, true, true]);
    expect(XprsCrypto.hasShared(a, pub), isTrue);
    expect(XprsCrypto.hasShared(b, pub), isTrue);
    // The other side works out the same secret.
    expect(XprsCrypto.ecdhShared(a, pub), XprsCrypto.ecdhShared(peer, _pub(a)));
  });

  test('a key that is none is not primed', () async {
    expect(await RnsCrypto.xprsPrime(BigInt.from(7), Uint8List(5)), isFalse);
  });
}
