import 'dart:async';

import 'package:reticulum/src/util/stall_watch.dart';
import 'package:test/test.dart';

const _q = Duration(milliseconds: 60);
Future<void> _wait(int quiets) =>
    Future<void>.delayed(_q * quiets + const Duration(milliseconds: 20));

void main() {
  test('fires after a quiet window with no progress, counting silences',
      () async {
    final seen = <int>[];
    final w = StallWatch(_q, seen.add)..start();
    await _wait(1);
    expect(seen, [1]);
    await _wait(1);
    expect(seen, [1, 2]);
    w.stop();
    await _wait(3);
    expect(seen, [1, 2]);
  });

  test('progress in a window keeps it from counting as a silence', () async {
    final seen = <int>[];
    final w = StallWatch(_q, seen.add)..start();
    final mover = Timer.periodic(_q ~/ 3, (_) => w.progress());
    await _wait(5);
    mover.cancel();
    expect(seen, isEmpty);
    await _wait(2);
    expect(seen, isNotEmpty);
    expect(seen.first, 1);
    w.stop();
  });

  test('stopped from its own callback, it fires no more', () async {
    late StallWatch w;
    var calls = 0;
    w = StallWatch(_q, (_) {
      calls++;
      w.stop();
    })
      ..start();
    await _wait(4);
    expect(calls, 1);
    expect(w.running, isFalse);
  });
}
