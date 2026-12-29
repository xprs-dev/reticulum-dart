/*
 * One file from many holders at once, in pieces: the scheduler of a torrent
 * download, apart from the links it runs over ([SwarmPeer]).
 *
 *   - Every piece is checked against its own hash, so a stranger's bytes are
 *     safe to use and a liar costs one piece.
 *   - Whoever has some pieces is a source: a peer still downloading says
 *     which ones it has, and is asked again as it gets more.
 *   - Sources come and go. More of them join while the download runs
 *     ([PieceSwarm.add]), and a link that went silent is opened again. A
 *     public hub drops links by itself (hub1, 2026-12-27: every 100 MB
 *     download stopped after 35 s); asking again on the dead one waited
 *     for ever.
 *   - The good sources carry the download: a costly one (on battery, on
 *     mobile data: a higher [SwarmSource.tier]) is asked only for what no
 *     better one connected has. Among equals the faster one simply comes
 *     back for the next piece sooner.
 *   - With more holders than places ([PieceSwarm.maxPeers]) each gets a try:
 *     the slowest one connected makes room for one not tried yet, and later
 *     for one that was faster ([PieceSwarm._makeRoom]).
 *   - [PieceOrder.any] takes the rarest pieces first, which is what keeps a
 *     swarm alive; [PieceOrder.sequential] takes them in order from
 *     [PieceSwarm.head], which is what playing needs. Both may be changed
 *     while it runs.
 */
import 'dart:async';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;

import '../reticulum/rns_identity.dart';
import 'file_transfer.dart';

/// In which order the pieces of a file are fetched.
enum PieceOrder { any, sequential }

/// A holder of the file, and what it costs to ask it (0 the best).
class SwarmSource {
  final RnsIdentity identity;
  final int tier;
  const SwarmSource(this.identity, {this.tier = 0});
}

/// An open link to one holder, serving one request at a time.
abstract class SwarmPeer {
  /// Which pieces it has, as it last said.
  PieceMask? get mask;

  /// Its link is gone.
  bool get dead;

  /// It is spoken to directly, not through a hub.
  bool get direct;

  /// Bytes `[offset, offset+length)`, or null (nothing came, link lost).
  Future<Uint8List?> range(int offset, int length);

  /// Asks it again which pieces it has.
  Future<void> refresh();
  void close();
}

/// What one source gave so far, for a screen.
class SwarmSourceStatus {
  final RnsIdentity identity;
  final int tier;
  final bool connected;
  final int bytes;
  final int have; // pieces it says it has

  /// The connection to it is a direct one now, and what came directly.
  final bool direct;
  final int directBytes;
  const SwarmSourceStatus(
      this.identity, this.tier, this.connected, this.bytes, this.have,
      {this.direct = false, this.directBytes = 0});
}

/// One request at a time to a source; it has [PieceSwarm.perSource] of them.
class _Slot {
  _Slot(this.source, this.nth);

  /// The first opens the way; the others follow when it is open.
  final int nth;
  SwarmSource source;
  SwarmPeer? peer;
  bool opening = false;
  bool banned = false; // it sent bytes that are not the piece
  int? piece; // what it is asked for now
  int fails = 0; // opens or requests in a row that brought nothing
  int bytes = 0, directBytes = 0;

  /// Since when it is connected and what it gave since; the rate (bytes a
  /// second) of the last time it was, 0 when it never was.
  int sinceMs = 0, sinceBytes = 0;
  double rate = 0;

  /// It makes room for another one after the piece it is on.
  bool leaving = false;
  Timer? again;
  int askedHaveMs = 0;

  bool get live => peer != null && !peer!.dead;
  bool isOf(RnsIdentity id) => source.identity.hexHash == id.hexHash;
}

class PieceSwarm {
  PieceSwarm({
    required this.size,
    required this.pieceSize,
    required this.hashes,
    required this.open,
    required this.accept,
    this.verify,
    Iterable<int> already = const [],
    PieceOrder order = PieceOrder.any,
    int head = 0,
    this.maxPeers = 8,
    this.perSource = 1,
    this.log,
    this.onProgress,
    Random? random,
  })  : count = pieceCountFor(size, pieceSize),
        _order = order,
        _head = head,
        _random = random ?? Random() {
    _done = Uint8List((count + 7) >> 3);
    for (final i in already) {
      if (i >= 0 && i < count && !has(i)) {
        _mark(i);
      }
    }
  }

  final int size, pieceSize, count;

  /// The pieces' SHA-256, 32 bytes each, one after another (the `.xpl` of
  /// XPRS.md 7.7.2).
  final Uint8List hashes;

  final Future<SwarmPeer?> Function(SwarmSource) open;

  /// A verified piece, in the order they are verified; the next one is
  /// asked for only when it is taken (written).
  final Future<void> Function(int piece, Uint8List bytes) accept;

  /// Checks a piece's bytes against [hashes] somewhere else (a worker: a MiB
  /// of SHA-256 is a dropped frame on a phone). Null: checked here.
  final Future<bool> Function(int piece, Uint8List bytes)? verify;
  final int maxPeers;

  /// How many pieces one source works on at a time, each over a link of its
  /// own. A piece takes some round trips of asking; with the next one asked
  /// for meanwhile, a far source is not idle for them.
  final int perSource;
  final void Function(String)? log;

  /// A piece landed, or a source came or went.
  final void Function()? onProgress;
  final Random _random;

  /// After how many failures in a row a source is given up.
  static int maxFails = 6;
  static Duration reopenFirst = const Duration(milliseconds: 500);

  /// How often a peer that is itself downloading is asked what it has now,
  /// while there is nothing else to ask it for.
  static Duration haveEvery = const Duration(seconds: 5);

  late final Uint8List _done;
  int _have = 0;
  int _first = 0; // no piece below it is missing
  final List<_Slot> _slots = [];
  final Set<int> _inFlight = {};
  PieceOrder _order;
  int _head;
  bool _cancelled = false;
  Object? _failed;
  Completer<void> _change = Completer<void>();
  Timer? _haveTimer;

  int get have => _have;
  bool get complete => _have == count;
  bool has(int i) => (_done[i >> 3] & (1 << (i & 7))) != 0;
  void _mark(int i) {
    _done[i >> 3] |= 1 << (i & 7);
    _have++;
  }

  PieceOrder get order => _order;
  set order(PieceOrder o) {
    _order = o;
    _settle();
  }

  /// The piece a player needs next ([PieceOrder.sequential] goes on from it).
  int get head => _head;
  set head(int i) {
    _head = i.clamp(0, count == 0 ? 0 : count - 1);
    _settle();
  }

  List<SwarmSourceStatus> get sources => [
        for (final s in _slots)
          if (s.nth == 0)
            SwarmSourceStatus(
                s.source.identity,
                s.source.tier,
                _same(s).any((o) => o.live),
                _same(s).fold(0, (n, o) => n + o.bytes),
                _same(s).fold(0, (n, o) => max(n, o.peer?.mask?.held ?? 0)),
                direct: _same(s).any((o) => o.live && o.peer!.direct),
                directBytes: _same(s).fold(0, (n, o) => n + o.directBytes))
      ];

  Iterable<_Slot> _same(_Slot s) =>
      perSource == 1 ? [s] : _slots.where((o) => o.isOf(s.source.identity));

  /// Another holder, or a better idea of what a known one costs. One that
  /// was given up is tried again: somebody just named it.
  void add(Iterable<SwarmSource> more) {
    for (final m in more) {
      final had = _slots.where((s) => s.isOf(m.identity)).toList();
      for (final s in had) {
        s.source = m;
        if (s.fails >= maxFails && !s.banned) s.fails = 0;
      }
      for (var n = had.length; n < perSource; n++) {
        _slots.add(_Slot(m, n));
      }
    }
    _settle();
  }

  void cancel() {
    _cancelled = true;
    _settle();
  }

  void _settle() {
    if (!_change.isCompleted) _change.complete();
  }

  /// Runs until every piece is accepted (true), until nobody is left to ask
  /// and nobody new came for [patience], or until [cancel] (false).
  Future<bool> run({Duration patience = Duration.zero}) async {
    if (count == 0 || hashes.length != count * 32) return false;
    try {
      while (!complete && !_cancelled && _failed == null) {
        _connect();
        _assign();
        if (complete) break;
        final hopeful = _slots.any((s) =>
            !s.banned &&
            (s.live || s.opening || (s.nth == 0 && s.fails < maxFails)));
        if (!hopeful) {
          if (patience == Duration.zero) break;
          try {
            await _change.future.timeout(patience);
          } on TimeoutException {
            break;
          }
        } else {
          await _change.future;
        }
        _change = Completer<void>();
      }
    } finally {
      _haveTimer?.cancel();
      for (final s in _slots) {
        s.again?.cancel();
        s.peer?.close();
      }
    }
    if (_failed != null) log?.call('writing a piece failed: $_failed');
    return complete && _failed == null;
  }

  /// Opens links to the best sources not connected, [maxPeers] at a time.
  void _connect() {
    var busy = 0;
    for (final s in _slots) {
      if (s.live || s.opening) busy++;
    }
    final idle = [
      for (final s in _slots)
        if (!s.live &&
            !s.opening &&
            !s.banned &&
            s.again == null &&
            s.fails < maxFails &&
            (s.nth == 0 || _same(s).any((o) => o.nth == 0 && o.live)))
          s
    ]..sort((a, b) => a.nth != b.nth
        ? a.nth.compareTo(b.nth)
        : a.source.tier != b.source.tier
            ? a.source.tier.compareTo(b.source.tier)
            : a.fails != b.fails
                ? a.fails.compareTo(b.fails)
                // Not tried yet before all others, then the fastest.
                : _worth(b).compareTo(_worth(a)));
    for (final s in idle) {
      if (busy >= maxPeers * perSource) return;
      busy++;
      s.opening = true;
      unawaited(open(s.source).then((p) {
        s
          ..peer = p
          ..leaving = false
          ..sinceBytes = 0
          ..sinceMs = DateTime.now().millisecondsSinceEpoch
          ..askedHaveMs = DateTime.now().millisecondsSinceEpoch;
      }, onError: (Object e) {
        log?.call('source not opened: $e');
      }).whenComplete(() {
        s.opening = false;
        if (s.live) {
          onProgress?.call();
        } else {
          _failedOnce(s);
        }
        _settle();
      }));
    }
  }

  double _worth(_Slot s) => s.rate == 0 ? double.infinity : s.rate;

  /// How long a source is watched before it is judged, and the least time
  /// between two that make room.
  static Duration trial = const Duration(seconds: 6);
  int _roomMs = 0;

  /// More holders than places: the slowest one connected, seen for [trial],
  /// leaves for one that was never tried when it gives less than half of the
  /// best, or for one that was clearly faster when it was connected. A holder
  /// that has nothing we want gives nothing, and leaves the same way.
  void _makeRoom() {
    final now = DateTime.now().millisecondsSinceEpoch;
    if (now - _roomMs < trial.inMilliseconds) return;
    final firsts = [for (final s in _slots) if (s.nth == 0 && !s.banned) s];
    final live = [for (final s in firsts) if (_same(s).any((o) => o.live)) s];
    if (live.length < maxPeers) return;
    double rateOf(_Slot s) => _same(s).where((o) => o.sinceMs > 0).fold(
        0.0, (r, o) => r + o.sinceBytes * 1000 / max(1, now - o.sinceMs));
    final waiting = [
      for (final s in firsts)
        if (!live.contains(s) && !s.opening && s.again == null && s.fails < maxFails)
          s
    ]..sort((a, b) => a.source.tier != b.source.tier
        ? a.source.tier.compareTo(b.source.tier)
        : _worth(b).compareTo(_worth(a)));
    if (waiting.isEmpty) return;
    final next = waiting.first;
    _Slot? worst;
    var least = double.infinity, best = 0.0;
    for (final s in live) {
      final r = rateOf(s);
      best = max(best, r);
      if (now - s.sinceMs < trial.inMilliseconds) continue;
      // Never a good one for a costly one.
      if (s.source.tier < next.source.tier) continue;
      if (r < least) {
        least = r;
        worst = s;
      }
    }
    if (worst == null) return;
    if (least >= (next.rate == 0 ? best / 2 : next.rate * 0.7)) return;
    _roomMs = now;
    log?.call('source ${worst.source.identity.hexHash.substring(0, 8)} '
        '(${least ~/ 1000} kB/s, the best gives ${best ~/ 1000}) makes room '
        'for ${next.source.identity.hexHash.substring(0, 8)}');
    for (final o in _same(worst)) {
      o.rate = max(1.0, least);
      o.leaving = true;
      if (o.piece == null) _leave(o);
    }
  }

  void _leave(_Slot s) {
    s.peer?.close();
    s
      ..peer = null
      ..leaving = false;
  }

  /// Nothing came from [s]: its link is opened again a little later, longer
  /// each time.
  void _failedOnce(_Slot s) {
    s.peer?.close();
    s.peer = null;
    if (++s.fails >= maxFails) {
      log?.call('source ${s.source.identity.hexHash.substring(0, 8)} given up');
      return;
    }
    s.again = Timer(reopenFirst * (1 << (s.fails - 1)), () {
      s.again = null;
      _settle();
    });
  }

  void _assign() {
    while (_first < count && has(_first)) {
      _first++;
    }
    final free = [
      for (final s in _slots)
        if (s.live && s.piece == null && !s.leaving) s
    ]..sort((a, b) => a.source.tier.compareTo(b.source.tier));
    if (free.isEmpty) return;
    final left = count - _have;
    var wanting = false;
    for (final s in free) {
      // The last pieces are asked of everybody free: one slow source must
      // not own the last two percent.
      final endgame = left <= free.length;
      final piece = _pick(s, endgame);
      if (piece == null) {
        final m = s.peer!.mask;
        if (m == null || !m.isComplete) wanting = true;
        continue;
      }
      s.piece = piece;
      _inFlight.add(piece);
      unawaited(_fetch(s, piece));
    }
    if (wanting) _askHaveLater();
  }

  /// The piece to ask [s] for, or null when it has none that is wanted.
  int? _pick(_Slot s, bool endgame) {
    final mask = s.peer!.mask;
    if (mask == null) return null;
    bool wanted(int i) =>
        !has(i) &&
        mask.has(i) &&
        (endgame
            ? _same(s).every((o) => o.piece != i)
            : !_inFlight.contains(i)) &&
        !_betterHas(s, i);
    if (_order == PieceOrder.sequential) {
      for (var i = max(_head, _first); i < count; i++) {
        if (wanted(i)) return i;
      }
      for (var i = _first; i < min(_head, count); i++) {
        if (wanted(i)) return i;
      }
      return null;
    }
    // From a random place, so two downloaders hold different pieces and have
    // something to give each other; the rarest of the first few found.
    int? best;
    var rare = 1 << 30, seen = 0;
    final span = count - _first;
    final from = _first + (span <= 1 ? 0 : _random.nextInt(span));
    for (var k = 0; k < span; k++) {
      var i = from + k;
      if (i >= count) i -= span;
      if (!wanted(i)) continue;
      var n = 0;
      for (final o in _slots) {
        if (o.nth == 0 && o.live && (o.peer!.mask?.has(i) ?? false)) n++;
      }
      if (n < rare) {
        rare = n;
        best = i;
      }
      if (rare <= 1 || ++seen >= 64) break;
    }
    return best;
  }

  /// A connected source of a better tier has piece [i] too.
  bool _betterHas(_Slot s, int i) {
    if (s.source.tier == 0) return false;
    for (final o in _slots) {
      if (o.source.tier < s.source.tier &&
          o.live &&
          (o.peer!.mask?.has(i) ?? false)) {
        return true;
      }
    }
    return false;
  }

  Future<void> _fetch(_Slot s, int piece) async {
    final offset = piece * pieceSize;
    final len = min(pieceSize, size - offset);
    Uint8List? bytes;
    try {
      bytes = await s.peer!.range(offset, len);
    } catch (e) {
      log?.call('piece $piece: $e');
    }
    s.piece = null;
    void release() {
      // Another source may be asked for the same one in the endgame.
      if (!_slots.any((o) => o.piece == piece)) _inFlight.remove(piece);
    }

    if (_cancelled || bytes == null || bytes.length != len) {
      if (!_cancelled) _failedOnce(s);
      release();
      return _settle();
    }
    s.fails = 0;
    s.sinceBytes += len;
    final direct = s.peer?.direct ?? false;
    if (s.leaving) _leave(s);
    if (has(piece)) {
      release();
      return _settle(); // the other answer was first
    }
    // The source goes on with the next piece while this one is checked.
    _settle();
    var good = false;
    try {
      good = verify == null ? _isPiece(piece, bytes) : await verify!(piece, bytes);
    } catch (e) {
      _failed ??= e;
      return _settle();
    }
    release();
    if (!good) {
      // It says these are the bytes and they are not: nothing more is
      // asked of it. What it gave before was checked too, and stays.
      log?.call('piece $piece from '
          '${s.source.identity.hexHash.substring(0, 8)} is not the piece');
      for (final o in _same(s)) {
        o.banned = true;
        o.peer?.close();
        o.peer = null;
      }
      return _settle();
    }
    if (has(piece)) return _settle();
    _mark(piece);
    s.bytes += len;
    if (direct) s.directBytes += len;
    _makeRoom();
    try {
      await accept(piece, bytes);
    } catch (e) {
      _failed ??= e;
    }
    onProgress?.call();
    _settle();
  }

  bool _isPiece(int piece, Uint8List bytes) {
    final h = crypto.sha256.convert(bytes).bytes;
    for (var k = 0; k < 32; k++) {
      if (h[k] != hashes[piece * 32 + k]) return false;
    }
    return true;
  }

  /// A source that is downloading too gets more pieces by itself and cannot
  /// tell us: it is asked again, only while somebody free has nothing we
  /// want.
  void _askHaveLater() {
    if (_haveTimer != null) return;
    _haveTimer = Timer(haveEvery, () {
      _haveTimer = null;
      for (final s in _slots) {
        if (!s.live || s.piece != null) continue;
        if (s.peer!.mask?.isComplete ?? false) continue;
        s.piece = -1; // busy with the question
        unawaited(s.peer!.refresh().whenComplete(() {
          s.piece = null;
          if (!s.live) _failedOnce(s);
          _settle();
        }));
      }
      _settle();
    });
  }
}
