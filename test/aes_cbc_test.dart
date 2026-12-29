import 'dart:math';
import 'dart:typed_data';

import 'package:pointycastle/export.dart' as pc;
import 'package:reticulum/src/services/reticulum/aes_cbc.dart';
import 'package:test/test.dart';

Uint8List _hex(String s) => Uint8List.fromList([
      for (var i = 0; i < s.length; i += 2)
        int.parse(s.substring(i, i + 2), radix: 16)
    ]);

void main() {
  test('NIST SP 800-38A F.2.5 and F.2.6', () {
    final k = AesCbcKey(_hex(
        '603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4'));
    final iv = _hex('000102030405060708090a0b0c0d0e0f');
    final plain = _hex('6bc1bee22e409f96e93d7e117393172a'
        'ae2d8a571e03ac9c9eb76fac45af8e51'
        '30c81c46a35ce411e5fbc1191a0a52ef'
        'f69f2445df4f9b17ad2b417be66c3710');
    final sealed = _hex('f58c4c04d6e5f1ba779eabfb5f7bfbd6'
        '9cfc4e967edb808d679f777bc6702c7d'
        '39f23369a9d9bacfa530e26304231461'
        'b2eb05e2c39be9fcda6c19078c6a9d1b');
    expect(k.encrypt(iv, plain), sealed);
    expect(k.decrypt(iv, sealed), plain);
  });

  test('the same as pointycastle, for any key, start and length', () {
    final r = Random(5);
    Uint8List some(int n) =>
        Uint8List.fromList(List.generate(n, (_) => r.nextInt(256)));
    for (var i = 0; i < 300; i++) {
      final key = some(32), iv = some(16), data = some(16 * r.nextInt(40));
      final c = pc.CBCBlockCipher(pc.AESEngine())
        ..init(true, pc.ParametersWithIV(pc.KeyParameter(key), iv));
      final theirs = Uint8List(data.length);
      for (var o = 0; o < data.length; o += 16) {
        c.processBlock(data, o, theirs, o);
      }
      // A view into something larger, as a packet is.
      final view = Uint8List.sublistView(
          Uint8List.fromList([9, ...data, 9]), 1, 1 + data.length);
      final k = AesCbcKey(key), sealed = k.encrypt(iv, view);
      expect(sealed, theirs);
      expect(k.decrypt(iv, sealed), data);
    }
  });
}
