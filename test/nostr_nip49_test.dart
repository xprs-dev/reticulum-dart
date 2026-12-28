import 'dart:typed_data';

import 'package:hex/hex.dart';
import 'package:reticulum/reticulum.dart';
import 'package:test/test.dart';

void main() {
  // The worked example of NIP-49.
  const text =
      'ncryptsec1qgg9947rlpvqu76pj5ecreduf9jxhselq2nae2kghhvd5g7dgjtcxfqtd67p9m0w57lspw8gsq6yphnm8623nsl8xn9j4jdzz84zm3frztj3z7s35vpzmqf6ksu8r89qk5z2zxfmu5gv8th8wclt0h4p';
  const key = '3501454135014541350145413501453fefb02227e449e57cf4d3a3ce05378683';

  test('opens the example of the specification', () async {
    final r = await Nip49.open(text, ['wrong', 'nostr']);
    expect(r, isNotNull);
    expect(HEX.encode(r!.$1), key);
    expect(r.$2, 1);
  });

  test('what it seals it opens, and nothing else does', () async {
    final k = Uint8List.fromList(HEX.decode(key));
    final sw = Stopwatch()..start();
    final s = await Nip49.seal(k, 'Abc' * 20, logN: 16);
    // ignore: avoid_print
    print('seal at 2^16: ${sw.elapsedMilliseconds} ms');
    expect(s, startsWith('ncryptsec1'));
    expect(await Nip49.open(s, ['abc' * 20, 'Abc' * 19]), isNull);
    expect((await Nip49.open(s, ['Abc' * 20]))!.$1, k);
    // Another last letter: a fixed one is the same in one run of 32.
    final other = s.endsWith('q') ? 'p' : 'q';
    expect(
        await Nip49.open('${s.substring(0, s.length - 1)}$other', ['Abc' * 20]),
        isNull);
    expect(await Nip49.open('nsec1nothing', ['x']), isNull);
  });
}
