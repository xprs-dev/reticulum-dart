import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

/// Writes to a socket whose other end may stop reading.
///
/// `Socket.add` never refuses: what the system does not take waits in this
/// program, without a limit. A public hub that kept sending to us and read
/// nothing for hours filled the memory of a station with 1,300 packets a
/// minute until it was killed (n5, 2026-12-29 and 30, three times in a day).
/// TCP keepalive does not see it: the other end answers every probe.
///
/// So what waits is counted here. Nothing taken for [quiet] while bytes wait
/// (a quarter of it once more than [maxWaiting] wait: a large file on a slow
/// link that moves is no stall), and [onStalled] is called once, in a turn of
/// its own, and nothing is taken any more: the owner drops the connection.
/// No timer: a connection nobody writes to does not grow.
class RnsSocketWriter {
  RnsSocketWriter(this.socket,
      {required this.onStalled,
      this.maxWaiting = 4 << 20,
      this.quiet = stallAfter});

  static const Duration stallAfter = Duration(seconds: 90);

  final Socket socket;

  /// Called with what was waiting, as words for the log.
  final void Function(String why) onStalled;
  final int maxWaiting;
  final Duration quiet;

  /// At most this much is handed over in one go, so that a slow link that
  /// still moves is seen to move.
  static const int _slice = 64 << 10;

  final List<Uint8List> _queue = [];
  int _waiting = 0; // bytes, handed over and queued
  bool _busy = false;
  bool _dead = false;
  final Stopwatch _sinceMoved = Stopwatch();
  Completer<void>? _drained;

  /// Bytes the system has not taken yet.
  int get waiting => _waiting;

  void add(Uint8List bytes) {
    if (_dead) return;
    if (_busy &&
        _sinceMoved.elapsed >
            (_waiting + bytes.length > maxWaiting ? quiet ~/ 4 : quiet)) {
      final why = '$_waiting bytes not taken, '
          'the last ${_sinceMoved.elapsed.inSeconds} s ago';
      stop();
      Timer.run(() => onStalled(why));
      return;
    }
    _queue.add(bytes);
    _waiting += bytes.length;
    if (!_busy) _next();
  }

  /// Everything added so far is with the system, or the writer has stopped.
  Future<void> get drained =>
      _busy ? (_drained ??= Completer<void>()).future : Future.value();

  /// Take nothing more and let go of what waits.
  void stop() {
    _dead = true;
    _queue.clear();
    _waiting = 0;
    _settle();
  }

  void _settle() {
    _busy = false;
    _drained?.complete();
    _drained = null;
  }

  void _next() {
    if (_dead) return;
    if (_queue.isEmpty) return _settle();
    if (!_busy) {
      _busy = true;
      _sinceMoved
        ..reset()
        ..start();
    }
    var n = 0, bytes = 0;
    while (n < _queue.length && (n == 0 || bytes < _slice)) {
      bytes += _queue[n++].length;
    }
    try {
      for (var i = 0; i < n; i++) {
        socket.add(_queue[i]);
      }
      _queue.removeRange(0, n);
      socket.flush().then((_) {
        if (_dead) return;
        _waiting -= bytes;
        _sinceMoved.reset();
        _next();
      }, onError: (Object _) => stop()); // the socket's own `done` says why
    } catch (_) {
      stop();
    }
  }
}
