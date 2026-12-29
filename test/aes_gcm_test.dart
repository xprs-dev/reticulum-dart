import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart' as c;
import 'package:reticulum/src/services/reticulum/aes_gcm_io.dart';
import 'package:test/test.dart';

Uint8List _hex(String s) => Uint8List.fromList([
      for (var i = 0; i < s.length; i += 2)
        int.parse(s.substring(i, i + 2), radix: 16)
    ]);

void main() {
  test('the vectors of the GCM specification (cases 1, 2, 4 and 16)', () {
    final none = Uint8List(0), n0 = Uint8List(12);
    expect(AesGcmKey(Uint8List(16)).seal(n0, none, none),
        _hex('58e2fccefa7e3061367f1d57a4e7455a'));
    expect(
        AesGcmKey(Uint8List(16)).seal(n0, none, Uint8List(16)),
        _hex('0388dace60b6a392f328c2b971b2fe78'
            'ab6e47d42cec13bdf53a67b21257bddf'));
    final plain = _hex('d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d'
        '8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39');
    final aad = _hex('feedfacedeadbeeffeedfacedeadbeefabaddad2');
    final n = _hex('cafebabefacedbaddecaf888');
    final k = _hex('feffe9928665731c6d6a8f9467308308');
    expect(
        AesGcmKey(k).seal(n, aad, plain),
        _hex('42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e'
            '21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091'
            '5bc94fbc3221a5db94fae95ae7121a47'));
    expect(
        AesGcmKey(Uint8List.fromList([...k, ...k])).seal(n, aad, plain),
        _hex('522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa'
            '8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662'
            '76fc6ece0f4e1768cddf8853bb2d551b'));
  });

  test('the same as package cryptography, and a changed bit is refused',
      () async {
    final r = Random(3);
    Uint8List some(int n) =>
        Uint8List.fromList(List.generate(n, (_) => r.nextInt(256)));
    for (var i = 0; i < 120; i++) {
      final key = some(i.isEven ? 16 : 32), n = some(12);
      final aad = some(r.nextInt(30)), data = some(r.nextInt(1300));
      final theirs = await (i.isEven
              ? c.AesGcm.with128bits()
              : c.AesGcm.with256bits())
          .encrypt(data, secretKey: c.SecretKey(key), nonce: n, aad: aad);
      final k = AesGcmKey(key), sealed = k.seal(n, aad, data);
      expect(sealed, [...theirs.cipherText, ...theirs.mac.bytes]);
      expect(k.open(n, aad, sealed), data);
      sealed[r.nextInt(sealed.length)] ^= 1 << r.nextInt(8);
      expect(k.open(n, aad, sealed), isNull);
    }
    expect(AesGcmKey(some(16)).open(some(12), some(3), some(9)), isNull);
  });
}
