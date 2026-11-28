// RnsLink.ensurePath waits for the path to be REPORTED (awaitPathForDest),
// not by looking again every 300 ms: it returns as soon as the path lands,
// gives up at its budget, and without an awaiter does not wait at all.
import 'dart:async';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:reticulum/reticulum.dart';

void main() {
  late RnsIdentity peer;
  setUpAll(() async => peer = await RnsIdentity.generate());

  test('returns as soon as the path is reported', () async {
    final hop = Uint8List.fromList(List.filled(16, 7));
    var have = false;
    var asked = 0;
    final sw = Stopwatch()..start();
    final got = await RnsLink.ensurePath(peer, 'files', const ['x'],
        nextHopForDest: (_) => have ? hop : null,
        hasPathForDest: (_) => have,
        requestPath: (_) => asked++,
        awaitPathForDest: (dest, within) async {
          expect(within, const Duration(seconds: 9));
          await Future<void>.delayed(const Duration(milliseconds: 50));
          have = true; // the engine reported it
          return true;
        },
        pathWait: const Duration(seconds: 9));
    expect(got, hop);
    expect(asked, 1);
    expect(sw.elapsed, lessThan(const Duration(seconds: 1)));
  });

  test('a path already held is not asked for, nor waited on', () async {
    var waited = false;
    final got = await RnsLink.ensurePath(peer, 'files', const ['x'],
        nextHopForDest: (_) => null, // a direct neighbour
        hasPathForDest: (_) => true,
        requestPath: (_) => fail('asked for a path it holds'),
        awaitPathForDest: (_, __) async => waited = true);
    expect(got, isNull);
    expect(waited, isFalse);
  });

  test('without an awaiter the path is asked for and nothing waits', () async {
    var asked = 0;
    final sw = Stopwatch()..start();
    await RnsLink.ensurePath(peer, 'files', const ['x'],
        nextHopForDest: (_) => null,
        hasPathForDest: (_) => false,
        requestPath: (_) => asked++);
    expect(asked, 1);
    expect(sw.elapsed, lessThan(const Duration(milliseconds: 200)));
  });
}
