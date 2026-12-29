/* [FilePlane] in an isolate. See file_plane.dart. */
import 'dart:async';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;

import '../../util/file_system.dart';
import '../reticulum/direct_lanes.dart';
import '../reticulum/rns_announce.dart';
import '../reticulum/rns_identity.dart';
import '../reticulum/rns_link.dart';
import '../reticulum/rns_packet.dart';
import '../reticulum/rns_resource.dart' show kMaxEfficientSize;
import '../reticulum/rns_transport_engine.dart';
import 'file_node.dart';
import 'file_plane.dart';
import 'serve_quota.dart';
import 'file_transfer.dart';
import 'partial_store.dart';
import 'piece_swarm.dart';

TransferableTypedData _give(Uint8List b) => TransferableTypedData.fromList([b]);
Uint8List? _take(Object? o) =>
    o is TransferableTypedData ? o.materialize().asUint8List() : null;

List<Object?>? _maskOut(PieceMask? m) =>
    m == null ? null : [m.pieceSize, m.count, m.size, m.bits];
PieceMask? _maskIn(Object? o) => o is List
    ? PieceMask(
        pieceSize: o[0] as int,
        count: o[1] as int,
        size: o[2] as int,
        bits: o[3] as Uint8List)
    : null;

/// Questions with an answer, over a port, either way.
class _Asks {
  _Asks(this._send);
  final void Function(List<Object?>) _send;
  final Map<int, Completer<Object?>> _open = {};
  int _n = 0;

  Future<Object?> ask(String what, List<Object?> args) {
    final q = ++_n;
    final c = _open[q] = Completer<Object?>();
    _send([what, q, ...args]);
    return c.future;
  }

  void answer(List m) => _open.remove(m[1])?.complete(m[2]);
  void end() {
    for (final c in _open.values.toList()) {
      c.complete(null);
    }
    _open.clear();
  }
}

Future<FilePlane?> spawnFilePlane(FilePlaneHost host) async {
  final prv = host.identity.getPrivateKey(), engine = host.transport.enginePort;
  if (prv == null || engine == null) return null;
  final p = _Plane(host);
  await p._start((
    out: p._port.sendPort,
    engine: engine,
    prv: prv,
    partialDir: host.partialDir,
    direct: host.direct,
    stun: host.stun,
    deposits: host.onDepositOffer != null,
  ));
  return p;
}

// ── The host's side ────────────────────────────────────────────────────────

class _Plane implements FilePlane {
  _Plane(this.host);
  final FilePlaneHost host;
  final ReceivePort _port = ReceivePort();
  final Completer<void> _up = Completer<void>();
  Isolate? _iso;
  SendPort? _cmd;
  late final _Asks _asks = _Asks((m) => _cmd?.send(m));

  // Link ids the plane has: outbound ones as it opens them, inbound ones
  // from their request. The oldest go; a file link lives minutes.
  final Set<String> _links = {};
  static const int _mostLinks = 4096;

  Future<void> _start(_Start s) async {
    _port.listen(_on);
    _iso = await Isolate.spawn(_planeMain, s,
        debugName: 'rns-files', onExit: _port.sendPort);
    await _up.future.timeout(const Duration(seconds: 20));
  }

  void _own(String id) {
    if (_links.length >= _mostLinks) _links.remove(_links.first);
    _links.add(id);
  }

  void _on(Object? m) {
    if (m is SendPort) {
      _cmd = m;
      if (!_up.isCompleted) _up.complete();
      return;
    }
    if (m is! List) {
      _asks.end(); // the isolate ended
      return;
    }
    switch (m[0]) {
      case 'a':
        _asks.answer(m);
      case 'own':
        _own(m[1] as String);
      case 'up':
        host.onPacket(m[1] as Uint8List, m[2] as String);
      case 'wantPath':
        host.requestPath?.call(m[1] as Uint8List);
      case 'progress':
        host.onProgress?.call(m[1] as Uint8List, m[2] as int, m[3] as int);
      case 'log':
        host.log?.call(m[1] as String);
      case 'load':
        host.onLoad?.call(FilePlaneLoad(
            m[1] as int, m[2] as int, m[3] as int, m[4] as int));
      case 'stored':
        host.onDepositStore?.call(m[1] as Uint8List, _take(m[2])!,
            m[3] as String, m[4] as int, m[5] as String);
      default:
        unawaited(_answer(m));
    }
  }

  /// What the plane needs to know of what we hold.
  Future<void> _answer(List m) async {
    Object? a;
    try {
      a = await _look(m);
    } catch (e) {
      host.log?.call('files: asked for ${m[0]}: $e');
    }
    _cmd?.send(['a', m[1], a]);
  }

  Future<Object?> _look(List m) async {
    final src = host.source;
    if (m[0] == 'offer') {
      final v = host.onDepositOffer?.call(m[2] as Uint8List, m[3] as int,
          m[4] as String, m[5] as String, m[6] as String, m[7] as String);
      return v == null ? null : [v.ok, v.reason, v.tier, v.originPubHex, v.ext];
    }
    final link = m[2] as String, hash = m[3] as Uint8List;
    if (m[0] == 'have') {
      final ps = m[4] as int;
      if (src is AsyncRangedFileSource) {
        return _maskOut(await src.pieceMaskAsync(hash, ps));
      }
      if (src is RangedFileSource) return _maskOut(src.pieceMask(hash, ps));
      final b = src.read(hash);
      return b == null ? null : _maskOut(PieceMask.full(b.length, ps));
    }
    Uint8List? b;
    var count = 0;
    if (m[0] == 'whole') {
      b = src.read(hash);
      count = b == null
          ? 0
          : (b.length - (m[4] as int) * kMaxEfficientSize)
              .clamp(0, b.length);
    } else if (m[0] == 'range') {
      final off = m[4] as int, len = m[5] as int;
      // Before reading: what may not be served is not read either.
      if (!host.quota.canServe(link, hash, len)) return null;
      if (src is AsyncRangedFileSource) {
        b = await src.readRangeAsync(hash, off, len);
      } else if (src is RangedFileSource) {
        b = src.readRange(hash, off, len);
      } else {
        final w = src.read(hash);
        if (w != null && off < w.length) {
          b = Uint8List.sublistView(w, off, (off + len).clamp(0, w.length));
        }
      }
      count = b?.length ?? 0;
    }
    if (b == null || !host.quota.canServe(link, hash, b.length)) return null;
    host.quota.record(link, hash, count);
    host.onServed?.call(hash, link);
    return _give(b);
  }

  @override
  bool owns(String linkId) => _links.contains(linkId);

  @override
  void packet(Uint8List raw, int arrivalHwMtu, {String? opens}) {
    if (opens != null) _own(opens);
    _cmd?.send(['pkt', raw, arrivalHwMtu]);
  }

  @override
  Future<SwarmPeer?> open(RnsIdentity holder, Uint8List fileHash, int pieceSize,
      {Uint8List? hashes}) async {
    final a = await _asks
        .ask('open', [holder.getPublicKey(), fileHash, pieceSize, hashes]);
    return a is List ? _FarPeer(this, a[0] as int, _maskIn(a[1])) : null;
  }

  @override
  Future<({Uint8List bytes, int size})?> readRange(RnsIdentity holder,
      Uint8List fileHash, int offset, int length, int pieceSize) async {
    final a = await _asks.ask('read',
        [holder.getPublicKey(), fileHash, offset, length, pieceSize]);
    return a is List ? (bytes: _take(a[0])!, size: a[1] as int) : null;
  }

  @override
  Future<Uint8List?> fetch(
          Uint8List fileHash, RnsIdentity holder, Duration timeout) async =>
      _take(await _asks.ask(
          'fetch', [holder.getPublicKey(), fileHash, timeout.inMilliseconds]));

  @override
  Future<bool> deposit(Uint8List sha, Uint8List bytes, String ext, Uint8List pub,
          Uint8List sig, RnsIdentity host, Duration timeout) async =>
      await _asks.ask('deposit', [
        sha, _give(bytes), ext, pub, sig, host.getPublicKey(), //
        timeout.inMilliseconds
      ]) ==
      true;

  @override
  Future<Uint8List> sha256(Uint8List bytes) async =>
      await _asks.ask('sha', [_give(bytes)]) as Uint8List? ??
      Uint8List.fromList(crypto.sha256.convert(bytes).bytes);

  @override
  set direct(bool on) => _cmd?.send(['direct', on]);

  @override
  void close() {
    // Its lanes and its place at the transport are given back first.
    _cmd?.send(['close']);
    _cmd = null;
    _asks.end();
    final iso = _iso;
    Timer(const Duration(seconds: 1), () {
      iso?.kill();
      _port.close();
    });
  }
}

/// A holder's link in the plane, as the piece swarm sees it.
class _FarPeer implements SwarmPeer {
  _FarPeer(this.plane, this.id, this.mask);
  final _Plane plane;
  final int id;
  @override
  PieceMask? mask;
  @override
  bool dead = false;
  @override
  bool direct = false;

  Object? _state(Object? a) {
    if (a is! List) {
      dead = true;
      return null;
    }
    if (a[0] as bool) dead = true;
    final m = _maskIn(a[1]);
    if (m != null) mask = m;
    return a.length > 2 ? a : null;
  }

  @override
  Future<Uint8List?> range(int offset, int length) async {
    final a = _state(await plane._asks.ask('get', [id, offset, length]));
    if (a is! List) return null;
    final b = _take(a[2]);
    if (b != null && a[3] is bool) FilePlane.pieceVerdict[b] = a[3] as bool;
    direct = a[4] as bool;
    return b;
  }

  @override
  Future<void> refresh() async => _state(await plane._asks.ask('again', [id]));

  @override
  void close() {
    dead = true;
    plane._cmd?.send(['shut', id]);
  }
}

// ── The isolate ────────────────────────────────────────────────────────────

typedef _Start = ({
  SendPort out,
  SendPort engine,
  Uint8List prv,
  String? partialDir,
  bool direct,
  List<String> stun,
  bool deposits,
});

void _planeMain(_Start s) => runZonedGuarded(() => _Work(s).run(),
    (e, _) => s.out.send(['log', 'files: unhandled $e']));

class _AskSource implements LaterFileSource {
  _AskSource(this.asks, this.link);
  final _Asks asks;
  final String link;
  @override
  Uint8List? read(Uint8List fileHash) => null;
  @override
  Future<Uint8List?> readLater(Uint8List fileHash, int fromSegment) async =>
      _take(await asks.ask('whole', [link, fileHash, fromSegment]));
  @override
  Future<Uint8List?> readRangeAsync(
          Uint8List fileHash, int offset, int length) async =>
      _take(await asks.ask('range', [link, fileHash, offset, length]));
  @override
  Future<PieceMask?> pieceMaskAsync(Uint8List fileHash, int pieceSize) async =>
      _maskIn(await asks.ask('have', [link, fileHash, pieceSize]));
}

class _Work {
  _Work(this.s);
  final _Start s;
  late final RnsTransportClient t;
  late final FileTransferNode node;
  late final RnsIdentity id;
  late final _Asks asks = _Asks(s.out.send);
  DirectLanes? lanes;
  final Map<int, ({SwarmPeer peer, int pieceSize, Uint8List? hashes})> _peers = {};
  int _n = 0;

  // What it did since the last word about it.
  final Stopwatch _busy = Stopwatch();
  int _in = 0, _ranges = 0, _served = 0;
  Timer? _say;

  void _count(int bytes) {
    _in += bytes;
    _say ??= Timer(const Duration(minutes: 1), () {
      _say = null;
      s.out.send(['load', _busy.elapsedMilliseconds, _in, _ranges, _served]);
      _busy.reset();
      _in = _ranges = _served = 0;
    });
  }

  Future<void> run() async {
    void log(String m) => s.out.send(['log', m]);
    id = await RnsIdentity.fromPrivateKey(s.prv);
    t = RnsTransportClient.attach(s.engine, log: log);
    node = FileTransferNode(
      identity: id,
      source: const EmptyFileSource(),
      // Whether something may be served is the host's to say, and it counts
      // ([_AskSource]). Without this the node made itself a second limit, the
      // default one: every device gave 512 MB a day and then nothing, a
      // desktop on mains power too (2026-12-28, a 1 GB torrent).
      serveQuota: ServeQuota.none(),
      sourceFor: (link) {
        _served++;
        return _AskSource(asks, link);
      },
      send: t.sendLinkAware,
      log: log,
      partialStore: s.partialDir == null
          ? null
          : FilePartialStore(fileSystem.directory(s.partialDir!)),
      nextHopFor: t.nextHopForIdentity,
      nextHopForDest: (h) => t.pathFor(h)?.nextHop,
      hasPathForDest: t.hasPath,
      awaitPathForDest: t.awaitPath,
      nextHopMtuForDest: t.nextHopInterfaceHwMtu,
      // The host knows more ways to ask (Bluetooth).
      requestPath: (h) => s.out.send(['wantPath', h]),
      pathFailed: (h) => t.pathFailed(h, reason: 'file link'),
      // Said before the request goes out: the answer finds its way here.
      onLinkOpened: (link, dest) {
        s.out.send(['own', _hex(link)]);
        final via = t.pathFor(dest)?.via;
        if (via != null) t.noteLinkIface(link, via);
      },
      onDepositOffer: !s.deposits
          ? null
          : (sha, size, ext, pub, sig, link) async {
              final a =
                  await asks.ask('offer', [sha, size, ext, pub, sig, link]);
              if (a is! List) return const DepositVerdict.reject('not hosting');
              return a[0] as bool
                  ? DepositVerdict.accept(
                      a[2] as int, a[3] as String, a[4] as String)
                  : DepositVerdict.reject(a[1] as String?);
            },
      onDepositStore: (sha, bytes, origin, tier, ext) =>
          s.out.send(['stored', sha, _give(bytes), origin, tier, ext]),
    );
    var last = 0;
    node.onFetchProgress = (h) {
      final now = DateTime.now().millisecondsSinceEpoch;
      if (now - last < 250) return;
      last = now;
      final p = node.fetchProgress(h);
      if (p != null) s.out.send(['progress', h, p.received, p.total]);
    };
    _direct(s.direct);
    final inbox = ReceivePort();
    s.out.send(inbox.sendPort);
    inbox.listen(_on);
  }

  void _on(Object? m) {
    m as List;
    _busy.start();
    try {
      switch (m[0]) {
        case 'pkt':
          final raw = m[1] as Uint8List;
          _count(raw.length);
          final p = RnsPacket.parse(raw);
          if (p != null) unawaited(node.handlePacket(p, arrivalHwMtu: m[2] as int));
        case 'a':
          asks.answer(m);
        case 'shut':
          _peers.remove(m[1])?.peer.close();
        case 'direct':
          _direct(m[1] as bool);
        case 'close':
          _direct(false);
          t.close();
        default:
          unawaited(_answer(m));
      }
    } finally {
      _busy.stop();
    }
  }

  Future<void> _answer(List m) async {
    Object? a;
    try {
      a = await _do(m);
    } catch (e) {
      s.out.send(['log', 'files: ${m[0]}: $e']);
    }
    s.out.send(['a', m[1], a]);
  }

  RnsIdentity _who(Object? pub) => RnsIdentity.fromPublicKey(pub as Uint8List);

  Future<Object?> _do(List m) async {
    switch (m[0]) {
      case 'open':
        final p = await node.openPeer(
            _who(m[2]), m[3] as Uint8List, m[4] as int);
        if (p == null) return null;
        final n = ++_n;
        _peers[n] =
            (peer: p, pieceSize: m[4] as int, hashes: m[5] as Uint8List?);
        return [n, _maskOut(p.mask)];
      case 'get':
        final e = _peers[m[2]];
        if (e == null) return null;
        final off = m[3] as int;
        final b = await e.peer.range(off, m[4] as int);
        _ranges++;
        bool? good;
        final h = e.hashes;
        if (b != null && h != null) {
          _busy.start();
          final i = off ~/ e.pieceSize * 32;
          final d = crypto.sha256.convert(b).bytes;
          good = i + 32 <= h.length;
          for (var k = 0; good! && k < 32; k++) {
            good = d[k] == h[i + k];
          }
          _busy.stop();
        }
        return [
          e.peer.dead,
          _maskOut(e.peer.mask),
          b == null ? null : _give(b),
          good,
          e.peer.direct,
        ];
      case 'again':
        final e = _peers[m[2]];
        if (e == null) return null;
        await e.peer.refresh();
        return [e.peer.dead, _maskOut(e.peer.mask)];
      case 'read':
        final r = await node.readRange(
            _who(m[2]), m[3] as Uint8List, m[4] as int, m[5] as int,
            pieceSize: m[6] as int);
        return r == null ? null : [_give(r.bytes), r.size];
      case 'fetch':
        final h = m[3] as Uint8List;
        final b = await node.fetch(h, _who(m[2]),
            timeout: Duration(milliseconds: m[4] as int));
        s.out.send(['progress', h, 0, 0]);
        return b == null ? null : _give(b);
      case 'deposit':
        return node.deposit(m[2] as Uint8List, _take(m[3])!, m[4] as String,
            m[5] as Uint8List, m[6] as Uint8List, _who(m[7]),
            timeout: Duration(milliseconds: m[8] as int));
      case 'sha':
        return Uint8List.fromList(crypto.sha256.convert(_take(m[2])!).bytes);
    }
    return null;
  }

  // ── Direct lanes ─────────────────────────────────────────────────────────

  void _direct(bool on) {
    if (!on) {
      node.direct = null;
      lanes?.close();
      lanes = null;
      return;
    }
    if (lanes != null) return;
    final l = lanes = DirectLanes.create(
        DirectLaneEvents(
          onUp: (lane, offered) async {
            t.addInterface(lane);
            // Who offered it wants our files: said on the lane alone, that
            // is the path to them now.
            if (!offered) {
              lane.send(
                  (await RnsAnnounceBuilder.build(id, kFilesApp, kFilesAspects))
                      .pack());
            }
          },
          onDown: (lane) {
            t.removeInterface(lane);
            node.directClosed(lane.label);
          },
          onPacket: _laneIn,
        ),
        stun: s.stun,
        log: (m) => s.out.send(['log', m]));
    if (l == null) return;
    node.direct = FileDirect(
      lanes: l,
      worth: (h) {
        final e = t.pathFor(h);
        // Somebody passes it on: a hub, or a neighbour on the LAN that does
        // (a phone at home heard a far device through the server beside it,
        // and got 1 KB packets of it). Not over a radio.
        final rank = e == null ? 0 : t.speedRankOf(e.via);
        return e != null && e.hops > 1 && rank >= 2 && rank < 4;
      },
      laneOf: (h) {
        final via = t.pathFor(h)?.via ?? '';
        return via.startsWith(DirectLanes.labelOf('')) ? via : null;
      },
      arrived: (h, label) => t.awaitPath(h, const Duration(seconds: 10),
          until: (e) => e.via == label),
    );
  }

  Future<void> _laneIn(Uint8List raw, String label) async {
    _count(raw.length);
    _busy.start();
    final p = RnsPacket.parse(raw);
    if (p == null) return _busy.stop();
    if (p.packetType == RnsPacketType.linkRequest) {
      t.noteLinkIface(RnsLink.linkIdFromRequest(p), label);
    }
    if (p.destType == RnsDestType.link) t.noteLinkIface(p.destHash, label);
    final mine = node.handlePacket(p, arrivalHwMtu: t.hwMtuForVia(label));
    _busy.stop();
    if (await mine) return;
    if (p.packetType == RnsPacketType.announce) {
      t.ingestRaw(raw, label);
    } else {
      s.out.send(['up', raw, label]);
    }
  }

  static String _hex(List<int> b) =>
      b.map((v) => v.toRadixString(16).padLeft(2, '0')).join();
}
