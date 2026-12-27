/*
 * A channel over a Reticulum link (RNS Channel.py and Buffer.py, wire
 * compatible): bytes that arrive whole and in order, both ways, for as long
 * as the link is open. A Resource carries one thing of a known size; this
 * carries a conversation (a terminal session, a stream).
 *
 * Wire: a DATA packet of context CHANNEL, encrypted under the link, holding
 *   type(2) sequence(2) length(2) body
 * of which this library speaks the one system type Reticulum defines, stream
 * data (0xff00): body = header(2) + bytes, the header being the stream id
 * (14 bits), 0x8000 for the end of the stream, 0x4000 for bz2.
 *
 * The receiver proves each packet (hash + signature); a packet without a
 * proof is sent again, longer apart each time, and after [maxTries] the
 * channel is over. A window of unproved packets grows while proofs come and
 * shrinks when one is missing. One one-shot deadline runs while something is
 * unproved, and none otherwise.
 */
import 'dart:async';
import 'dart:collection';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:archive/archive.dart' show BZip2Decoder;

import 'rns_link.dart';
import 'rns_packet.dart';

class _Sent {
  _Sent(this.raw);
  final Uint8List raw;

  /// The packet hash of each time it was sent: a proof of any of them will do.
  final Set<String> hashes = {};
  int tries = 0, sentMs = 0, dueMs = 0;
}

class RnsChannel {
  RnsChannel(this.link, this.send);

  final RnsLink link;
  final void Function(Uint8List raw) send;

  static const int _streamType = 0xff00;
  static const int _overhead = 8; // envelope 6, stream header 2
  static const int _windowStart = 4, _windowMax = 48;

  /// Reticulum accepts a sequence this far ahead of the one it waits for.
  static const int _ahead = 48;

  /// A repeat every ten seconds at the slowest: with this many tries a
  /// connection that comes back within a minute goes on.
  static const int maxTries = 12;
  static const int _slowestMs = 10000;

  /// One packet holds at most this, however wide the link: a key typed does
  /// not wait behind a quarter of a megabyte.
  static const int maxBody = 8192;

  /// The largest a compressed body may become (RawChannelWriter).
  static const int _maxInflated = 16 * 1024;

  /// Bytes of a stream, in order. [end]: the peer writes no more to it.
  void Function(int stream, Uint8List bytes, bool end)? onData;

  /// The channel is over: closed, or the peer stopped proving. Once.
  void Function()? onClosed;

  bool get closed => _closed;
  bool _closed = false;

  /// Nothing written waits for its proof.
  bool get idle => _queue.isEmpty && _unproved.isEmpty;

  /// Everything written so far arrived, the channel closed, or [within] went
  /// by: what to wait for before closing the link after the last words.
  Future<void> settled(Duration within) {
    if (idle || _closed) return Future.value();
    return (_settled ??= Completer<void>())
        .future
        .timeout(within, onTimeout: () {});
  }

  Completer<void>? _settled;
  void _settle() {
    _settled?.complete();
    _settled = null;
  }

  int repeated = 0;

  // ---- sending ----
  final Queue<Uint8List> _queue = Queue();
  final Queue<_Sent> _unproved = Queue();
  int _nextTx = 0;
  int _window = _windowStart;
  double _rttMs = 0;
  Timer? _due;

  int get _body => math.min(link.mdu - _overhead, maxBody);

  /// Write [bytes] to [stream]; [end]: nothing more will be written to it.
  void write(int stream, List<int> bytes, {bool end = false}) {
    if (_closed || (bytes.isEmpty && !end)) return;
    final b = bytes is Uint8List ? bytes : Uint8List.fromList(bytes);
    var at = 0;
    do {
      final n = math.min(b.length - at, _body);
      final last = at + n == b.length;
      final head = (stream & 0x3fff) | (end && last ? 0x8000 : 0);
      final seq = _nextTx;
      _nextTx = (_nextTx + 1) & 0xffff;
      _queue.add(Uint8List(_overhead + n)
        ..buffer.asByteData().setUint16(0, _streamType)
        ..buffer.asByteData().setUint16(2, seq)
        ..buffer.asByteData().setUint16(4, n + 2)
        ..buffer.asByteData().setUint16(6, head)
        ..setRange(_overhead, _overhead + n, b, at));
      at += n;
    } while (at < b.length);
    _pump();
  }

  void _pump() {
    while (!_closed && _queue.isNotEmpty && _unproved.length < _window) {
      final s = _Sent(_queue.removeFirst());
      _unproved.add(s);
      _out(s);
    }
    _arm();
  }

  void _out(_Sent s) {
    // Encrypted anew each time, as Reticulum does: a repeat is another packet
    // to the nodes between, which drop one they have seen.
    final raw = link.encrypt(s.raw, context: RnsContext.channel).pack();
    s.hashes.add(_key(RnsPacket.parse(raw)!.packetHash()));
    s.tries++;
    s.sentMs = _now();
    final base = math.max((_rttMs == 0 ? 1000 : _rttMs) * 2.5, 250);
    final wait = base * math.pow(1.5, s.tries - 1) + _unproved.length * 20;
    s.dueMs = s.sentMs + math.min(wait, _slowestMs).toInt();
    send(raw);
  }

  /// One deadline, for the packet due first.
  void _arm() {
    _due?.cancel();
    _due = null;
    if (_closed || _unproved.isEmpty) return;
    var first = _unproved.first.dueMs;
    for (final s in _unproved) {
      if (s.dueMs < first) first = s.dueMs;
    }
    _due = Timer(Duration(milliseconds: math.max(0, first - _now())), _late);
  }

  void _late() {
    final now = _now();
    var missed = false;
    for (final s in _unproved.toList()) {
      if (s.dueMs > now) continue;
      if (s.tries >= maxTries) return close();
      missed = true;
      repeated++;
      _out(s);
    }
    if (missed) _window = math.max(_windowStart, _window ~/ 2);
    _arm();
  }

  /// A PROOF on this link. True when it was for a packet of this channel.
  Future<bool> handleProof(RnsPacket p) async {
    if (p.data.length < 32) return false;
    final h = _key(Uint8List.sublistView(p.data, 0, 32));
    _Sent? find() {
      for (final s in _unproved) {
        if (s.hashes.contains(h)) return s;
      }
      return null;
    }

    if (find() == null) return false;
    if (!await link.validatePacketProof(p)) return true;
    // Looked up again: another proof may have settled it meanwhile.
    final s = find();
    if (s == null || _closed) return true;
    _unproved.remove(s);
    // Only a packet sent once says how long the way is.
    if (s.tries == 1) {
      final took = math.max(1, _now() - s.sentMs).toDouble();
      _rttMs = _rttMs == 0 ? took : _rttMs * 0.8 + took * 0.2;
      if (_window < _windowMax) _window++;
    }
    _pump();
    if (idle) _settle();
    return true;
  }

  // ---- receiving ----
  int _nextRx = 0;
  final Map<int, Uint8List> _early = {};

  /// A DATA packet of context CHANNEL on this link: proved, then handed on in
  /// its turn.
  void handleData(RnsPacket p) {
    if (_closed) return;
    final Uint8List plain;
    try {
      plain = link.decrypt(p);
    } catch (_) {
      return;
    }
    if (plain.length < 6) return;
    final d = ByteData.sublistView(plain);
    final seq = d.getUint16(2);
    final gap = (seq - _nextRx) & 0xffff;
    final behind = gap >= 0x8000;
    // Too far ahead to keep: not proved, so it comes again.
    if (!behind && gap > _ahead) return;
    // One we had is proved again: its first proof was lost.
    unawaited(link.provePacket(p).then((r) {
      if (!_closed) send(r.pack());
    }, onError: (Object _) {}));
    if (behind) return;
    _early[seq] = plain;
    while (!_closed) {
      final next = _early.remove(_nextRx);
      if (next == null) break;
      _nextRx = (_nextRx + 1) & 0xffff;
      _take(next);
    }
  }

  void _take(Uint8List m) {
    final d = ByteData.sublistView(m);
    if (d.getUint16(0) != _streamType || m.length < _overhead) return;
    final head = d.getUint16(6);
    var body = Uint8List.sublistView(m, _overhead);
    if (head & 0x4000 != 0) {
      try {
        body = Uint8List.fromList(BZip2Decoder().decodeBytes(body));
      } catch (_) {
        return close(); // a hole in the stream is worse than its end
      }
      if (body.length > _maxInflated) return close();
    }
    onData?.call(head & 0x3fff, body, head & 0x8000 != 0);
  }

  /// End it here. The link is the owner's to close.
  void close() {
    if (_closed) return;
    _closed = true;
    _due?.cancel();
    _queue.clear();
    _unproved.clear();
    _early.clear();
    _settle();
    final f = onClosed;
    onClosed = null;
    f?.call();
  }

  static int _now() => DateTime.now().millisecondsSinceEpoch;
  static String _key(Uint8List b) => String.fromCharCodes(b);
}
