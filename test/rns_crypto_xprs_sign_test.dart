// An XPRS signature made on the crypto worker verifies like one made inline.
import 'dart:typed_data';

import 'package:reticulum/src/services/reticulum/rns_crypto.dart';
import 'package:reticulum/src/util/xprs_crypto.dart';
import 'package:test/test.dart';

void main() {
  test('signed on the worker, verified anywhere', () async {
    final d = BigInt.parse(
        '1f2e3d4c5b6a79881f2e3d4c5b6a79881f2e3d4c5b6a79881f2e3d4c5b6a7988',
        radix: 16);
    final dBytes = Uint8List(32);
    var v = d;
    for (var i = 31; i >= 0; i--) {
      dBytes[i] = (v & BigInt.from(0xff)).toInt();
      v >>= 8;
    }
    final digest = Uint8List.fromList(List.generate(32, (i) => i * 7));
    final sig = await RnsCrypto.xprsSign(dBytes, digest);
    expect(sig, isNotNull);
    expect(sig!.length, 48);
    expect(XprsCrypto.verify(digest, sig, XprsCrypto.publicKeyXOnly(d)), isTrue);
    expect(await RnsCrypto.xprsVerify(XprsCrypto.publicKeyXOnly(d), digest, sig),
        isTrue);
  });
}
