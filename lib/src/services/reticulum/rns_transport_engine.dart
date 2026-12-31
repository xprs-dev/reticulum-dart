/*
 * RNS transport engine isolate.
 *
 * Phase 1a of moving the Reticulum node off the UI isolate: the PACKET PLANE —
 * RnsTransport with its announce validation (budgeted Ed25519 via the crypto
 * worker, which spawns per-isolate and therefore lives HERE), dedup, path
 * table, transit forwarding, rebroadcast fan-out and passive-mode governor —
 * runs in a dedicated isolate. A public-hub announce flood costs the UI
 * isolate nothing but the raw byte hand-off.
 *
 * The interfaces (sockets, radios) stay with the owner for now and are
 * registered here as EXTERNAL interfaces: the owner pumps inbound frames in
 * with [RnsTransportClient.ingestRaw] and outbound frames come back as tx
 * events dispatched to the real interface's send(). Stage B moves the
 * dart:io sockets in here too; the BLE/WiFi-Direct radios are plugin-bound to
 * the root isolate and will always bridge this way.
 *
 * The client mirrors the path table for the owner's many synchronous reads
 * (pathFor / hasPath / nextHopForIdentity / graph building): the engine pushes
 * an upsert after every accepted announce plus a 2s sweep of entries whose
 * updatedMs moved (sibling-path upgrades). The mirror is a routing HINT on the
 * client side — authoritative routing (rebroadcast, transit, link pinning)
 * happens in the engine, so brief mirror staleness is harmless.
 */
import 'dart:async';
import 'dart:isolate';
import 'dart:typed_data';

import 'rns_stamps.dart';
import 'rns_announce.dart';
import 'rns_identity.dart';
import 'rns_packet.dart';
import 'rns_transport.dart';

/// Main-isolate handle to the transport engine. Method names deliberately
/// mirror [RnsTransport] so the owner swaps types with minimal churn.
class RnsTransportClient implements RnsInterfaceRegistry {
  RnsTransportClient._(this.log);

  final void Function(String msg)? log;

  /// Validated announce arrived (post-budget, post-crypto). hops = wire hops.
  void Function(RnsAnnounce ann, int hops, String via)? onAnnounce;

  /// An inbound path request asked for a destination — forwarded from the
  /// engine so the host can answer for its OWN destinations (between two Dart
  /// nodes nobody else will). Rate-limited engine-side.
  void Function(Uint8List destHash)? onPathRequest;

  /// Engine stats push (~2s): passive flag, announce rate, path count.
  void Function()? onStats;

  SendPort? _cmd;
  Isolate? _iso;
  final Map<String, RnsInterface> _ifaces = {};
  final Map<String, RnsPathEntry> _pathMirror = {};
  static const int _mirrorCap = 2048;

  bool _passive = false;
  double _annRate = 0;
  int _verifyShed = 0;
  int _priVerifyShed = 0;
  int _pathAnswers = 0;
  int _selfEcho = 0;
  int _rebroadcast = 0;
  Uint8List? _transportIdValue;
  bool _edgeBridgeValue = false;
  bool _edgeQuietValue = false;

  // ── lifecycle ─────────────────────────────────────────────────────────────

  static Future<RnsTransportClient> spawn({
    void Function(String msg)? log,
  }) async {
    final c = RnsTransportClient._(log);
    await c._start();
    return c;
  }

  /// Another isolate's handle to the engine behind [engine] (the port the
  /// first client gives, [enginePort]): it sends, asks for paths, registers
  /// interfaces of its own and mirrors the path table. Announces stay with
  /// the first client.
  static RnsTransportClient attach(SendPort engine,
      {void Function(String msg)? log}) {
    final c = RnsTransportClient._(log).._attached = true;
    final port = c._port = ReceivePort();
    final ready = Completer<void>()..complete();
    port.listen((m) => c._onEngineMessage(m, ready));
    c._cmd = engine;
    engine.send(['client', port.sendPort]);
    return c;
  }

  bool _attached = false;
  ReceivePort? _port;

  /// Where the engine is reached, for [attach] in another isolate.
  SendPort? get enginePort => _cmd;

  /// Interfaces of every client, by label: rank and hardware MTU.
  final Map<String, (int, int)> _known = {};

  Future<void> _start() async {
    final fromEngine = _port = ReceivePort();
    final ready = Completer<void>();
    fromEngine.listen((msg) => _onEngineMessage(msg, ready));
    _iso = await Isolate.spawn(
      _engineMain,
      fromEngine.sendPort,
      debugName: 'rns-transport',
    );
  await ready.future.timeout(const Duration(seconds: 20));
  }

  void close() {
    if (_attached) _send(['clientGone', _port!.sendPort]);
    _port?.close();
    _iso?.kill(priority: Isolate.immediate);
    _iso = null;
    _cmd = null;
    final waiting = [for (final l in _pathWaiters.values) ...l];
    _pathWaiters.clear();
    for (final w in waiting) {
      if (!w.done.isCompleted) w.done.complete(false);
    }
  }

  void _onEngineMessage(Object? msg, Completer<void> ready) {
    if (msg is SendPort) {
      _cmd = msg;
      if (!ready.isCompleted) ready.complete();
      return;
    }
    if (msg is! List || msg.isEmpty) return;
    switch (msg[0] as String) {
      case 'tx':
        final iface = _ifaces[msg[1] as String];
        if (iface != null) {
          try {
            iface.send(msg[2] as Uint8List);
          } catch (_) {/* dead iface — owner reaps it via its own signals */}
        }
      case 'ann':
        final cb = onAnnounce;
        if (cb == null) return;
        final publicKey = msg[2] as Uint8List;
        final ann = RnsAnnounce(
          destHash: msg[1] as Uint8List,
          publicKey: publicKey,
          nameHash: msg[3] as Uint8List,
          appData: msg[4] as Uint8List,
          ratchet: msg[5] as Uint8List?,
          identity: RnsIdentity.fromPublicKey(publicKey),
        );
        final linkCost = msg.length > 8 ? msg[8] : null;
        if (linkCost is double) RnsStamps.noteLinkCost(ann.destHash, linkCost);
        try {
          cb(ann, msg[6] as int, msg[7] as String);
        } catch (_) {}
      case 'path':
        final publicKey = msg[2] as Uint8List;
        final destHash = msg[1] as Uint8List;
        final key = _hex(destHash);
        _pathMirror.remove(key); // re-insert at tail = LRU refresh
        _pathMirror[key] = RnsPathEntry(
          destHash: destHash,
          identity: RnsIdentity.fromPublicKey(publicKey),
          publicKey: publicKey,
          appData: msg[3] as Uint8List,
          hops: msg[4] as int,
          via: msg[5] as String,
          nextHop: msg[6] as Uint8List?,
          updatedMs: msg[7] as int,
        );
        while (_pathMirror.length > _mirrorCap) {
          _pathMirror.remove(_pathMirror.keys.first);
        }
        _wakePathWaiters(key, _pathMirror[key]!);
      case 'pathGone':
        _dropPath(_hex(msg[1] as Uint8List));
      case 'iface':
        _known[msg[1] as String] = (msg[2] as int, msg[3] as int);
      case 'ifaceGone':
        _known.remove(msg[1] as String);
      case 'pathreq':
        try {
          onPathRequest?.call(msg[1] as Uint8List);
        } catch (_) {}
      case 'stats':
        _passive = msg[1] as bool;
        _annRate = msg[2] as double;
        if (msg.length > 5) {
          _verifyShed = msg[4] as int;
          _priVerifyShed = msg[5] as int;
        }
        if (msg.length > 6) _pathAnswers = msg[6] as int;
        if (msg.length > 7) _selfEcho = msg[7] as int;
        if (msg.length > 8) _rebroadcast = msg[8] as int;
        if (msg.length > 9) _uplinkHeld = msg[9] as int;
        try {
          onStats?.call();
        } catch (_) {}
      case 'log':
        log?.call(msg[1] as String);
    }
  }

  void _send(List<Object?> cmd) => _cmd?.send(cmd);

  // ── config (mirrors RnsTransport fields) ──────────────────────────────────

  set transportId(Uint8List? id) {
    _transportIdValue = id;
    _send(['transportId', id]);
  }

  Uint8List? get transportId => _transportIdValue;

  set edgeQuiet(bool v) {
    _edgeQuietValue = v;
    _send(['edgeQuiet', v]);
  }

  bool get edgeQuiet => _edgeQuietValue;

  set edgeBridge(bool v) {
    _edgeBridgeValue = v;
    _send(['edgeBridge', v]);
  }

  bool get edgeBridge => _edgeBridgeValue;

  void setPriorityAnnounceNames(Iterable<String> names) =>
      _send(['priorityNames', names.toList()]);

  void setPassive(bool value, {bool auto = false}) =>
      _send(['setPassive', value, auto]);

  bool get passive => _passive;
  double get announceRatePerSec => _annRate;

  /// Announces dropped for want of a verify token since start, split by class:
  /// [verifyBudgetShed] foreign announces, [priVerifyBudgetShed] our own overlay
  /// (chat/files/dht/relay/lxmf/wapp). A climbing priority count means real 1:1
  /// traffic is being shed and the priority verify budget is too small.
  int get verifyBudgetShed => _verifyShed;
  int get priVerifyBudgetShed => _priVerifyShed;

  /// Path requests answered for OTHER stations — the number that says whether
  /// being a transport node is doing anybody any good.
  int get pathAnswersServed => _pathAnswers;

  /// Frames dropped because they were our own rebroadcast coming back.
  int get selfEchoDropped => _selfEcho;

  /// Announce copies re-aired onto other interfaces (one per interface).
  int get announcesRebroadcast => _rebroadcast;

  // ── interfaces (external — sockets/radios stay with the owner) ───────────

  @override
  void addInterface(RnsInterface iface) {
    _ifaces[iface.label] = iface;
    _send([
      'ifaceAdd',
      iface.label,
      iface.speedRank,
      iface.hardwareMtu,
      iface.edge,
      iface.announceOnly,
      iface.uplink,
      iface.quiet,
      iface.client,
      _port?.sendPort, // whose it is: what goes out on it goes there
    ]);
  }

  @override
  void greet(String label) => _send(['greet', label]);

  @override
  void removeInterface(RnsInterface iface) {
    _ifaces.remove(iface.label);
    _send(['ifaceRemove', iface.label]);
  }

  // ── packet plane ──────────────────────────────────────────────────────────

  /// Hand an inbound frame to the engine (announce validation, path learning,
  /// transit forwarding, rebroadcast). Fire-and-forget: validated announces
  /// come back via [onAnnounce].
  void ingestRaw(Uint8List raw, String via) => _send(['ingest', raw, via]);

  void sendOnAll(Uint8List raw) => _send(['sendOnAll', raw]);

  /// [RnsTransport.sendAnnounce], on the engine.
  void sendAnnounce(Uint8List raw, Uint8List destHash, {bool uplinks = true}) =>
      _send(['sendAnnounce', raw, destHash, uplinks]);

  /// [RnsTransport.uplinkAnnouncesHeld], mirrored with the other stats.
  int get uplinkAnnouncesHeld => _uplinkHeld;
  int _uplinkHeld = 0;

  void sendLinkAware(Uint8List raw) => _send(['sendLinkAware', raw]);

  void noteLinkIface(Uint8List linkId, String via) =>
      _send(['noteLinkIface', linkId, via]);

  /// Ask for a path. Rate-limited per destination inside the engine; [force]
  /// is for a request somebody is waiting on (see [RnsTransport.requestPath]).
  void requestPath(Uint8List destHash, {bool force = false}) =>
      _send(['requestPath', destHash, force]);

  /// Report that routing to [destHash] failed to deliver — see
  /// [RnsTransport.pathFailed]. The engine forgets the entry and asks again;
  /// the mirror drops it here so the owner's next synchronous read does not
  /// hand the same dead route straight back out.
  void pathFailed(Uint8List destHash, {String reason = ''}) {
    _dropPath(_hex(destHash));
    _send(['pathFailed', destHash, reason]);
  }

  void _dropPath(String key) {
    final gone = _pathMirror.remove(key);
    if (gone == null) return;
    // Siblings of the same peer ride the same dead interface.
    final idHex = _hex(gone.identity.hash);
    _pathMirror.removeWhere(
        (_, e) => _hex(e.identity.hash) == idHex && e.via == gone.via);
  }

  void sendDataTo(Uint8List destHash, Uint8List data,
          {int context = RnsContext.none}) =>
      _send(['sendDataTo', destHash, data, context]);

  /// Connectionless PLAIN packet — see [RnsTransport.sendPlainTo].
  void sendPlainTo(Uint8List destHash, Uint8List data,
          {int context = RnsContext.none}) =>
      _send(['sendPlainTo', destHash, data, context]);

  // ── path reads (mirror) ───────────────────────────────────────────────────

  RnsPathEntry? pathFor(Uint8List destHash) => _pathMirror[_hex(destHash)];
  bool hasPath(Uint8List destHash) => _pathMirror.containsKey(_hex(destHash));

  final Map<String, List<_PathWaiter>> _pathWaiters = {};

  /// Completes true as soon as a path to [destHash] is held that satisfies
  /// [until] (any path when null): at once if one already is, else when the
  /// engine reports one. False when [within] passes first.
  ///
  /// This is the event the "request a path, then look again every few hundred
  /// ms" loops were waiting for (docs/performance.md 8.31). It does not ask
  /// for the path: call [requestPath] first, as before.
  Future<bool> awaitPath(Uint8List destHash, Duration within,
      {bool Function(RnsPathEntry e)? until}) {
    final key = _hex(destHash);
    final held = _pathMirror[key];
    if (held != null && (until == null || until(held))) {
      return Future.value(true);
    }
    final w = _PathWaiter(until);
    (_pathWaiters[key] ??= []).add(w);
    w.deadline = Timer(within, () {
      final list = _pathWaiters[key];
      list?.remove(w);
      if (list != null && list.isEmpty) _pathWaiters.remove(key);
      if (!w.done.isCompleted) w.done.complete(false);
    });
    return w.done.future;
  }

  void _wakePathWaiters(String key, RnsPathEntry e) {
    final list = _pathWaiters[key];
    if (list == null) return;
    for (final w in [...list]) {
      bool ok;
      try {
        ok = w.until == null || w.until!(e);
      } catch (_) {
        ok = false;
      }
      if (!ok) continue;
      list.remove(w);
      w.deadline?.cancel();
      if (!w.done.isCompleted) w.done.complete(true);
    }
    if (list.isEmpty) _pathWaiters.remove(key);
  }
  int get pathCount => _pathMirror.length;

  Uint8List? nextHopForIdentity(RnsIdentity identity) {
    final want = _hex(identity.hash);
    for (final e in _pathMirror.values) {
      if (_hex(e.identity.hash) == want) return e.nextHop;
    }
    return null;
  }

  int nextHopInterfaceHwMtu(Uint8List destHash) {
    final path = pathFor(destHash);
    if (path == null) return kRnsMtu;
    return hwMtuForVia(path.via);
  }

  int hwMtuForVia(String via) =>
      _ifaces[via]?.hardwareMtu ?? _known[via]?.$2 ?? kRnsMtu;

  int speedRankOf(String label) =>
      _ifaces[label]?.speedRank ?? _known[label]?.$1 ?? 2;

  /// Diagnostic mirror of [RnsTransport.pathInfo].
  Map<String, dynamic>? pathInfo(Uint8List destHash) {
    final e = _pathMirror[_hex(destHash)];
    if (e == null) return null;
    return {
      'nextHop': e.nextHop == null ? null : _hex(e.nextHop!),
      'via': e.via,
      'hops': e.hops,
      'ageMs': DateTime.now().millisecondsSinceEpoch - e.updatedMs,
      'identity': _hex(e.identity.hash),
    };
  }

  /// Labels of the owner-registered interfaces.
  List<String> get interfaceLabels => _ifaces.keys.toList(growable: false);

  static String _hex(List<int> b) =>
      b.map((v) => v.toRadixString(16).padLeft(2, '0')).join();
}

/// One caller of [RnsTransportClient.awaitPath].
class _PathWaiter {
  _PathWaiter(this.until);
  final bool Function(RnsPathEntry e)? until;
  final Completer<bool> done = Completer<bool>();
  Timer? deadline;
}

// ── engine isolate ───────────────────────────────────────────────────────────

/// Engine-side stand-in for an owner-held interface: send() bounces the frame
/// back to the owner, which dispatches it to the real socket/radio.
class _ExtIface implements RnsInterface {
  @override
  final bool quiet;
  @override
  final bool client;
  _ExtIface({
    this.quiet = false,
    this.client = false,
    required this.label,
    required this.speedRank,
    required this.hardwareMtu,
    required this.edge,
    required this.announceOnly,
    this.uplink = false,
    required SendPort toMain,
  }) : _toMain = toMain;

  @override
  final String label;
  @override
  final int speedRank;
  @override
  final int hardwareMtu;
  @override
  final bool edge;
  @override
  final bool announceOnly;
  @override
  final bool uplink;
  final SendPort _toMain;

  @override
  void send(Uint8List packetRaw) => _toMain.send(['tx', label, packetRaw]);
}

// Guard the isolate: an unhandled async error is fatal by default, and a dead
// transport isolate means routing stops with nothing but a stack trace on
// stderr. dart:io raises exactly this class of error on its own — a socket
// torn down while a read event is already queued throws from a dart:io timer,
// outside any stream we listen to. Log it and keep routing.
Future<void> _engineMain(SendPort toMain) async {
  runZonedGuarded(
    () => _engineBody(toMain),
    (e, st) => toMain.send(['log', 'RNS/engine: unhandled $e']),
  );
}

Future<void> _engineBody(SendPort toMain) async {
  final transport = RnsTransport(
    log: (m) => toMain.send(['log', 'RNS/engine: $m']),
  );
  transport.onPathRequest =
      (wanted) => toMain.send(['pathreq', Uint8List.fromList(wanted)]);
  final ifaces = <String, _ExtIface>{};

  // Who mirrors the paths: the first client and those that attached.
  final clients = <SendPort>[toMain];
  void tell(List<Object?> m, {SendPort? not}) {
    for (final c in clients) {
      if (c != not) c.send(m);
    }
  }

  void pushPath(RnsPathEntry e, {SendPort? only}) {
    final m = [
      'path',
      e.destHash,
      e.publicKey,
      e.appData,
      e.hops,
      e.via,
      e.nextHop,
      e.updatedMs,
    ];
    only == null ? tell(m) : only.send(m);
  }

  // The main isolate's mirror of paths and stats. Both used to go on a 10 s
  // clock that swept the whole table for what had changed: 360 wake-ups an
  // hour on a phone in a pocket, for paths that change a few times a day.
  // Now a changed path is marked by the transport ([RnsTransport.onPathChanged])
  // and the batch is posted [pathFlushAfter] later, one post per burst, and
  // never sooner than [pathFlushGap] after the last post, so an announce
  // flood is at most one post per gap. With nothing changing, nothing wakes.
  // (It was posted a flat ten seconds after the first change, which made a
  // repointed path later than the old sweep had: a Global message to the
  // next archiver took 10 s at best on the three-station bench, 4 s before.)
  //
  // Stats are counters for the status pages: they ride each path post (the
  // moments something is happening) and a once-a-minute pass, which posts
  // only when a number moved.
  List<Object?> lastStats = const [];
  void postStats({bool force = false}) {
    final stats = <Object?>[
      'stats',
      transport.passive,
      transport.announceRatePerSec,
      transport.pathCount,
      transport.verifyBudgetShed,
      transport.priVerifyBudgetShed,
      transport.pathAnswersServed,
      transport.selfEchoDropped,
      transport.announcesRebroadcast,
      transport.uplinkAnnouncesHeld,
    ];
    var same = stats.length == lastStats.length;
    for (var i = 0; same && i < stats.length; i++) {
      same = stats[i] == lastStats[i];
    }
    if (same && !force) return;
    lastStats = stats;
    toMain.send(stats);
  }

  const pathFlushAfter = Duration(milliseconds: 250);
  const pathFlushGap = Duration(seconds: 2);
  final changed = <String, RnsPathEntry>{};
  Timer? pathFlush;
  var lastFlushMs = 0;
  Duration nextFlushIn() {
    final now = DateTime.now().millisecondsSinceEpoch;
    final gapLeft = lastFlushMs + pathFlushGap.inMilliseconds - now;
    return gapLeft > pathFlushAfter.inMilliseconds
        ? Duration(milliseconds: gapLeft)
        : pathFlushAfter;
  }

  void flushPaths() {
    pathFlush = null;
    lastFlushMs = DateTime.now().millisecondsSinceEpoch;
    var pushed = 0;
    for (final key in changed.keys.toList()) {
      pushPath(changed.remove(key)!);
      if (++pushed >= 256) break; // bound one post's port traffic
    }
    postStats();
    // What a flood left over goes in the next batch; an empty set arms nothing.
    if (changed.isNotEmpty) pathFlush = Timer(nextFlushIn(), flushPaths);
  }

  transport.onPathChanged = (e) {
    changed[RnsTransportClient._hex(e.destHash)] = e;
    pathFlush ??= Timer(nextFlushIn(), flushPaths);
  };
  Timer.periodic(const Duration(minutes: 1), (_) => postStats());

  final inbox = ReceivePort();
  toMain.send(inbox.sendPort);
  await for (final msg in inbox) {
    if (msg is! List || msg.isEmpty) continue;
    try {
      switch (msg[0] as String) {
        case 'ifaceAdd':
          final iface = _ExtIface(
            label: msg[1] as String,
            speedRank: msg[2] as int,
            hardwareMtu: msg[3] as int,
            edge: msg[4] as bool,
            announceOnly: msg[5] as bool,
            uplink: msg.length > 6 && msg[6] as bool,
            quiet: msg.length > 7 && msg[7] as bool,
            client: msg.length > 8 && msg[8] as bool,
            toMain: msg.length > 9 && msg[9] is SendPort
                ? msg[9] as SendPort
                : toMain,
          );
          ifaces[iface.label] = iface;
          transport.addInterface(iface);
          tell(['iface', iface.label, iface.speedRank, iface.hardwareMtu]);
        case 'greet':
          transport.greet(msg[1] as String);
        case 'ifaceRemove':
          final iface = ifaces.remove(msg[1] as String);
          if (iface != null) transport.removeInterface(iface);
          tell(['ifaceGone', msg[1]]);
        case 'client':
          final c = msg[1] as SendPort;
          for (final i in ifaces.values) {
            c.send(['iface', i.label, i.speedRank, i.hardwareMtu]);
          }
          for (final e in transport.paths.toList()) {
            pushPath(e, only: c);
          }
          clients.add(c);
        case 'clientGone':
          clients.remove(msg[1] as SendPort);
        case 'ingest':
          final raw = msg[1] as Uint8List;
          final via = msg[2] as String;
          final p = RnsPacket.parse(raw);
          if (p == null) break;
          final ann = await transport.ingest(p, via);
          if (ann != null) {
            toMain.send([
              'ann',
              ann.destHash,
              ann.publicKey,
              ann.nameHash,
              ann.appData,
              ann.ratchet,
              p.hops,
              via,
              // The link cost its stamp announced (Reticulum 1.6): remembered
              // here, where announces are validated, and needed on the main
              // isolate, where links are opened. A link request below it is
              // dropped unanswered by a Python 1.6.2 node.
              RnsStamps.linkCostOf(ann.destHash),
            ]);
            final e = transport.pathFor(ann.destHash);
            if (e != null) {
              // Posted now with its announce; not again in the next batch.
              changed.remove(RnsTransportClient._hex(e.destHash));
              pushPath(e);
            }
          }
        case 'sendOnAll':
          transport.sendOnAll(msg[1] as Uint8List);
        case 'sendAnnounce':
          transport.sendAnnounce(msg[1] as Uint8List, msg[2] as Uint8List,
              uplinks: msg[3] as bool);
        case 'sendLinkAware':
          transport.sendLinkAware(msg[1] as Uint8List);
        case 'noteLinkIface':
          transport.noteLinkIface(msg[1] as Uint8List, msg[2] as String);
        case 'requestPath':
          transport.requestPath(msg[1] as Uint8List,
              force: msg.length > 2 && msg[2] == true);
        case 'pathFailed':
          transport.pathFailed(msg[1] as Uint8List,
              reason: msg[2] as String);
          tell(['pathGone', msg[1]]);
        case 'sendDataTo':
          transport.sendDataTo(msg[1] as Uint8List, msg[2] as Uint8List,
              context: msg[3] as int);
        case 'sendPlainTo':
          transport.sendPlainTo(msg[1] as Uint8List, msg[2] as Uint8List,
              context: msg[3] as int);
        case 'setPassive':
          transport.setPassive(msg[1] as bool, auto: msg[2] as bool);
        case 'transportId':
          transport.transportId = msg[1] as Uint8List?;
        case 'edgeQuiet':
          transport.edgeQuiet = msg[1] as bool;
        case 'edgeBridge':
          transport.edgeBridge = msg[1] as bool;
        case 'priorityNames':
          transport.priorityAnnounceNames
            ..clear()
            ..addAll((msg[1] as List).cast<String>());
      }
    } catch (e) {
      toMain.send(['log', 'RNS/engine: cmd error: $e']);
    }
  }
}
