import 'dart:async';

/// A silence deadline for something in flight: [onStall] runs once [quiet]
/// has passed with no [progress], and again after each further [quiet] of
/// silence, until [stop].
///
/// This is the shape of a transfer's stall recovery without a clock that
/// ticks for its whole life. [progress] only sets a flag (one write per
/// packet, no timer work); a deadline that comes due after bytes moved just
/// starts the next window and does nothing else, so a silence is noticed
/// between one and two [quiet]s after the last progress. Stopped, or never
/// started, it arms nothing.
/// (docs/performance.md 8.31, shapes 1 and 7.)
class StallWatch {
  final Duration quiet;

  /// Called with the number of silences in a row (1, 2, ...), reset to 0 by
  /// [progress]. May call [stop].
  final void Function(int stalls) onStall;

  StallWatch(this.quiet, this.onStall);

  Timer? _due;
  bool _moved = false;
  int _stalls = 0;
  bool _on = false;

  bool get running => _on;
  int get stalls => _stalls;

  /// Start (or restart) watching: the first deadline is [quiet] from now.
  void start() {
    _on = true;
    _stalls = 0;
    _moved = false;
    _arm();
  }

  /// Something moved: the window running now is not a silence.
  void progress() {
    _moved = true;
    _stalls = 0;
  }

  void stop() {
    _on = false;
    _due?.cancel();
    _due = null;
  }

  void _arm() {
    _due?.cancel();
    _due = Timer(quiet, _fire);
  }

  void _fire() {
    _due = null;
    if (!_on) return;
    if (_moved) {
      _moved = false; // it moved meanwhile: watch the next window
      _arm();
      return;
    }
    _stalls++;
    onStall(_stalls);
    if (_on) _arm();
  }
}
