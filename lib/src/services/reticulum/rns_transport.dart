/*
 * RNS transport: announce/path table + transport-node forwarding (RNS 1.3.5).
 *
 * Reticulum is NOT a DHT — destinations announce themselves and each node keeps,
 * per destination, the path it last heard the most recent announce on. A
 * TRANSPORT node also rebroadcasts inbound announces onto its other interfaces
 * so destinations on one segment become reachable from another (the bridging
 * that lets BLE / LoRa / LAN segments interconnect).
 *
 * Hop accounting (RNS/Transport.py): a received packet's hop count is +1'd on
 * arrival (the hop just taken). The path table stores that incremented value,
 * and a rebroadcast carries it on the wire as HEADER_2 with transport_type=
 * TRANSPORT and transport_id = this node's (relay) identity hash. The origin's
 * announce signature does not cover hops, so the original announce data is reused
 * verbatim.
 */
import 'dart:async';
import 'dart:math';
import 'dart:typed_data';

import 'rns_announce.dart';
import 'rns_crypto.dart';
import 'rns_identity.dart';
import 'rns_link.dart';
import 'rns_packet.dart';
import 'rns_stamps.dart';

/// RNS PATHFINDER_M — maximum hops.
const int kRnsMaxHops = 128;

/// A transport interface: something that can send a raw RNS packet, with a
/// stable label so the transport can avoid echoing a packet back out the way it
/// came.
abstract class RnsInterface {
  String get label;
  void send(Uint8List packetRaw);

  /// True for discovery-only interfaces (e.g. the LAN UDP interface) that carry
  /// announces but DROP all data packets. A path learned on such an interface
  /// can never carry a link/DHT/file transfer, so it must not shadow a path
  /// learned on a data-capable interface (the hub). Default false.
  bool get announceOnly => false;

  /// Relative link speed for path preference among equally-capable paths:
  /// a co-located peer reachable over BOTH the LAN and an internet hub (or
  /// BLE) should be reached over the fastest medium. Higher = faster.
  /// 3 = LAN, 2 = TCP/UDP (default), 1 = BLE.
  int get speedRank => 2;

  /// The hardware MTU this interface can carry, used for link MTU discovery
  /// (RNS Interface.HW_MTU). The default [kRnsMtu] means "no discovery" — links
  /// over this interface stay at the 500-byte protocol MTU. Interfaces that can
  /// carry larger frames (TCP) override this to negotiate bigger resource parts.
  int get hardwareMtu => kRnsMtu;

  /// True for low-capacity EDGE interfaces (e.g. BLE) when this node is an
  /// [RnsTransport.edgeBridge]. The bridge propagates announces heard on an edge
  /// UP onto core interfaces, but never re-airs the core (internet) announce
  /// flood back onto an edge — that would saturate BLE and starve APRS. Default
  /// false.
  bool get edge => false;

  /// True for a client connection to a SHARED transport somebody else runs (a
  /// public hub). An announce heard on one uplink is never re-aired onto
  /// another: the hubs carry the same flood already, and a phone that is a
  /// client of four of them is not their bridge. Everything local (LAN, BLE,
  /// a hub we run ourselves) stays false, so local peers still reach every
  /// uplink. Default false.
  bool get uplink => false;
  /// True for a client that wants no announce flood at all: a browser through
  /// a gateway (RnsFrameInterface). It gets what it asked for (path answers,
  /// its links' traffic), never the announces of others rebroadcast, and
  /// the node's own announces only while it is asking for a path
  /// ([RnsTransport.quietAnnounceWindow]). Default false.
  bool get quiet => false;

  /// True for one client's connection to a hub this node runs. What it has
  /// itself it announced here, so a question for somebody unknown is asked on
  /// to it only when it passes on for others ([RnsTransport._relays]).
  bool get client => false;
}

/// Where we last heard an identity, and how confident we still are about it.
class _FastVia {
  _FastVia(this.label, this.heardMs);

  /// Interface label the identity was heard on.
  final String label;

  /// When we last heard the identity ON [label] — not merely when we last heard
  /// the identity at all, which is what makes this an expiry and not an LRU.
  int heardMs;

  /// Consecutive announces heard on a slower medium instead of [label].
  int misses = 0;
}

class RnsPathEntry {
  final Uint8List destHash;
  final RnsIdentity identity;
  final Uint8List publicKey;
  Uint8List appData;

  /// [appData] as the destination signed it, a Reticulum 1.6 stamp block
  /// included: what a re-announce is compared with ([RnsAnnounce.signedAppData]).
  Uint8List signedAppData;
  int hops; // RNS convention: received wire hops + 1
  String via; // interface label the announce arrived on
  // Next-hop transport id (16B) when the destination is reachable THROUGH a
  // transport node (the relayer's id from the HEADER_2 announce); null when the
  // destination is a direct neighbour. To send to a transported destination we
  // emit HEADER_2 with transport_type=TRANSPORT and transport_id=[nextHop] so the
  // transport forwards it.
  Uint8List? nextHop;
  int updatedMs;

  /// The announce PAYLOAD that taught us this path (pubkey + name/random hash +
  /// signature + app data), kept only while this node is a transport node.
  /// Answering a path request means re-emitting the ORIGINAL announce, signed by
  /// the destination itself — a relayer cannot forge one, so it must keep the
  /// bytes it heard. A leaf keeps none of this (null) and pays nothing.
  Uint8List? announceData;

  RnsPathEntry({
    required this.destHash,
    required this.identity,
    required this.publicKey,
    required this.appData,
    required this.hops,
    required this.via,
    required this.nextHop,
    required this.updatedMs,
    this.announceData,
    Uint8List? signedAppData,
  }) : signedAppData = signedAppData ?? appData;
}

/// The narrow capability a connection-spawning interface (TCP server/gateway)
/// needs: registering each accepted connection as an interface. Implemented by
/// both the in-process [RnsTransport] and the isolate-hosted
/// RnsTransportClient, so servers work identically against either.
abstract class RnsInterfaceRegistry {
  void addInterface(RnsInterface iface);
  void removeInterface(RnsInterface iface);

  /// A client that has just come in on interface [label] is told who is here.
  void greet(String label);
}

class RnsTransport implements RnsInterfaceRegistry {
  final void Function(String msg)? log;

  /// When set, this node acts as a TRANSPORT node and rebroadcasts inbound
  /// announces onto its other interfaces, tagged with [transportId] (16-byte
  /// relay identity hash).
  Uint8List? transportId;

  /// Scoped "edge bridge" relaying (e.g. a phone bridging BLE peers onto the
  /// internet hubs). When true, [_rebroadcast] only propagates announces heard
  /// on an [RnsInterface.edge] interface, and only onto NON-edge (core)
  /// interfaces — so local BLE peers become reachable from the internet, but the
  /// internet announce flood is never re-aired back onto BLE (which would
  /// saturate it and starve APRS that shares the radio). Packet/link forwarding
  /// ([_maybeForward]) is unaffected and bridges both directions. When false
  /// (default) rebroadcast behaves like a normal transport node.
  bool edgeBridge = false;

  /// Full transport-node rebroadcast, MINUS the edge bearers: announces heard
  /// anywhere are carried onto every other non-edge interface (so this node
  /// forwards for the whole network, not only for its own edge peers), but
  /// nothing is ever aired onto an edge interface. That last clause is not
  /// politeness: re-airing a public hub's announce flood onto BLE saturates the
  /// radio and starves the traffic sharing it. This is what a promoted station
  /// (mains + fixed link) sets; [edgeBridge] stays the narrower role for a
  /// battery leaf that merely lifts its BLE peers onto the internet.
  bool edgeQuiet = false;

  final List<RnsInterface> _interfaces = [];
  final Map<String, RnsPathEntry> _paths = {};

  /// Destinations whose unforwarded link requests were last logged: when,
  /// and how many came since (one line a minute each).
  final Map<String, (int, int)> _unforwardedLogged = {};

  /// LRU cap on the path table. A phone leaf attached to a full transport hub
  /// hears the entire network's announces; without a cap the table grows
  /// unbounded (the old out-of-memory). 2048 is far more than any one device
  /// talks to while keeping memory bounded.
  ///
  /// A peer heard directly on a connection that is still up is never what
  /// the cap drops (see [_evictPastCap]): there are only as many as there
  /// are live neighbours, and losing one cut a hub's own clients off.
  final int maxPaths;

  // Budget for verifying announces from *new* destinations, so a public hub's
  // network-wide flood can't build an endless crypto backlog on phone hardware.
  // Re-announces of known destinations are exempt (cheap, and keep active paths
  // fresh). Our own overlay's announces are priority-exempt below.
  static const int _annBudgetPerWindow = 1;
  static const int _annBudgetWindowMs = 3000;
  int _annWindowStart = 0;
  int _annCount = 0;
  // Ceiling on REAL Ed25519 verifications per window for FOREIGN announces —
  // known-destination re-announces included (a re-announce whose app_data churned
  // misses the trustIf fast-path and costs a full verify), so a busy hub's flood
  // can't keep the crypto pipeline saturated. Priority (our own overlay)
  // announces draw from a SEPARATE budget of the same size below, so foreign
  // churn can't starve them. Same size serves both.
  static const int _verifyBudgetPerWindow = 8;
  int _verifyWindowStart = 0;
  int _verifyCount = 0;

  // Priority announces (our OWN overlay dests — chat/files/dht/relay/lxmf/wapp)
  // get a SEPARATE verify allowance so a foreign hub's flood exhausting the
  // general budget above cannot shed one. Without this, an inbound XPRS 1:1
  // (which rides an `xprs/wapp` announce carrying fresh app_data, so it always
  // needs a real verify) was dropped on a busy node whenever the general budget
  // was spent on foreign churn — the measured cause of intermittent phone→phone
  // delivery. It is a SEPARATE budget, not an exemption, because
  // `_isPriorityAnnounce` matches a public, spoofable name_hash: a forged fld of
  // our overlay's name_hash is thus still bounded to this window and cannot peg
  // the crypto pipeline. Our own overlay announces are few, so the real traffic
  // always fits.
  int _priVerifyWindowStart = 0;
  int _priVerifyCount = 0;

  // Announces shed for want of a verify token, by class. Read for diagnostics
  // (`/api/rns/status`): a climbing [priVerifyBudgetShed] means real overlay
  // traffic is being dropped and this budget is too small for the load.
  int verifyBudgetShed = 0;
  int priVerifyBudgetShed = 0;

  // Two kinds of announce have an allowance of their own, because losing one
  // costs far more than freshness: a neighbour on the other end of a
  // connection saying where it is, and the answer to a path request of ours.
  // Towards a hub a node announces once an hour ([ownUplinkAnnounceGap]).
  // After a restart of a hub its 70 clients all came back within minutes, the
  // eight a window above were gone, and a client whose announce was shed
  // stayed on a route from before that led nowhere (measured 2026-12-23:
  // every answer to it lost, though it was connected).
  //
  // Each connection and each destination asked for has [_nearPerWindow], and
  // all of them together [_nearInAll], so a peer lying about its hops or
  // forging answers spends its own allowance, never the processor.
  static const int _nearPerWindow = 16;
  static const int _nearInAll = 96;
  final Map<String, int> _near = {};
  int _nearWindowStart = 0;
  int _nearCount = 0;

  bool _takeNearToken(RnsPacket p, String via) {
    final String who;
    if (p.hops == 0 && p.headerType == RnsHeaderType.header1) {
      who = via;
    } else if (p.context == RnsContext.pathResponse) {
      final key = _hex(p.destHash);
      if (!_asked.containsKey(key) && !_pathWaiters.containsKey(key)) {
        return false;
      }
      who = key;
    } else {
      return false;
    }
    final nowMs = DateTime.now().millisecondsSinceEpoch;
    if (nowMs - _nearWindowStart >= _annBudgetWindowMs) {
      _nearWindowStart = nowMs;
      _nearCount = 0;
      _near.clear();
    }
    final n = _near[who] ?? 0;
    if (n >= _nearPerWindow || _nearCount >= _nearInAll) return false;
    _near[who] = n + 1;
    _nearCount++;
    return true;
  }

  bool _takeVerifyToken({bool priority = false}) {
    final nowMs = DateTime.now().millisecondsSinceEpoch;
    if (priority) {
      if (nowMs - _priVerifyWindowStart >= _annBudgetWindowMs) {
        _priVerifyWindowStart = nowMs;
        _priVerifyCount = 0;
      }
      if (_priVerifyCount >= _verifyBudgetPerWindow) {
        priVerifyBudgetShed++;
        return false;
      }
      _priVerifyCount++;
      return true;
    }
    if (nowMs - _verifyWindowStart >= _annBudgetWindowMs) {
      _verifyWindowStart = nowMs;
      _verifyCount = 0;
    }
    if (_verifyCount >= _verifyBudgetPerWindow) {
      verifyBudgetShed++;
      return false;
    }
    _verifyCount++;
    return true;
  }

  // Announce name_hashes (10-byte, hex) that must NEVER be shed by the budget —
  // our OWN overlay's destinations (e.g. XPRS chat/files/dht/relay). They're
  // rare in the public-hub flood but essential for peer discovery; the host
  // fills this with RnsDestination.nameHash(app, aspects) for each. The name
  // hash is a constant per app+aspects, so one cheap lookup identifies them
  // without verifying the signature.
  final Set<String> priorityAnnounceNames = {};
  // Offset of the 10-byte name_hash in announce data: after the 64-byte pubkey.
  static const int _annPubkeyLen = 64;
  static const int _annNameHashLen = 10;

  bool _isPriorityAnnounce(RnsPacket p) {
    if (priorityAnnounceNames.isEmpty) return false;
    final d = p.data;
    if (d.length < _annPubkeyLen + _annNameHashLen) return false;
    final nh = _hex(Uint8List.sublistView(
        d, _annPubkeyLen, _annPubkeyLen + _annNameHashLen));
    return priorityAnnounceNames.contains(nh);
  }
  final Set<String> _seenPackets = {};
  // Link table for transport forwarding: link_id hex -> the two interfaces the
  // link bridges (created when we forward a LINKREQUEST). Lets us route every
  // subsequent link-addressed packet (proof, link data, resource) both ways.
  final Map<String, _LinkRoute> _linkTable = {};
  static int maxLinkRoutes = 4096;
  static const int _linkRouteTtlMs = 3600 * 1000; // 1h idle

  // ── Passive (leaf) mode under CPU pressure ───────────────────────────────
  // Relaying the whole public-hub announce flood (rebroadcasting every inbound
  // announce onto every other interface, plus link/resource transit) is what
  // pegs a phone CPU and ANRs the app. When the inbound announce rate shows the
  // node can't afford that work, it drops to PASSIVE: it stays connected to all
  // hubs and keeps announcing + receiving its OWN traffic (the hubs do the
  // relaying), but stops relaying OTHER nodes' traffic. It auto-resumes when the
  // network quiets. This keeps a constrained device usable without leaving the
  // mesh — exactly the real-world "my CPU can't take it, so go passive" case.
  bool _passive = false;
  bool get passive => _passive;

  /// When true (default), [passive] is managed automatically from the observed
  /// announce load. Set false to pin the mode (manual override / tests).
  bool autoPassive = true;

  /// Force passive on/off (also stops auto-management until re-enabled).
  void setPassive(bool value, {bool auto = false}) {
    autoPassive = auto;
    if (_passive != value) {
      _passive = value;
      log?.call('passive ${value ? 'ON (manual)' : 'OFF (manual)'}');
    }
  }

  // Inbound-announce-rate sampler (the relay-work proxy: relay cost rises with
  // announces/sec × interface count). Sampled even while passive so we can tell
  // when the flood has subsided enough to safely resume relaying. Hysteresis: go
  // passive after a few sustained high-rate seconds, resume after a longer calm.
  static const int _loadHighPerSec = 50; // above → relaying would peg a phone
  static const int _loadLowPerSec = 12;  // below → relaying is affordable again
  static const int _overSecsToPassive = 3;
  static const int _underSecsToActive = 10;
  int _loadWinStartMs = 0;
  int _annInWin = 0;
  int _overSecs = 0;
  int _underSecs = 0;
  double _lastAnnPerSec = 0;

  /// Most recent measured inbound announce rate (announces/second).
  double get announceRatePerSec => _lastAnnPerSec;

  void _accountAnnounceLoad() {
    final now = DateTime.now().millisecondsSinceEpoch;
    if (_loadWinStartMs == 0) _loadWinStartMs = now;
    _annInWin++;
    final elapsed = now - _loadWinStartMs;
    if (elapsed < 1000) return;
    final perSec = _annInWin * 1000 / elapsed;
    _lastAnnPerSec = perSec;
    _loadWinStartMs = now;
    _annInWin = 0;
    if (!autoPassive) return;
    if (perSec >= _loadHighPerSec) {
      _underSecs = 0;
      _overSecs++;
      if (!_passive && _overSecs >= _overSecsToPassive) {
        _passive = true;
        log?.call(
            'passive ON — announce flood ${perSec.round()}/s, shedding relay to save CPU');
      }
    } else if (perSec <= _loadLowPerSec) {
      _overSecs = 0;
      _underSecs++;
      if (_passive && _underSecs >= _underSecsToActive) {
        _passive = false;
        log?.call(
            'passive OFF — announce load ${perSec.round()}/s, resuming relay');
      }
    } else {
      _overSecs = 0;
      _underSecs = 0;
    }
  }

  RnsTransport({this.log, this.transportId, this.maxPaths = 2048});

  int get pathCount => _paths.length;

  /// Frames discarded because they were our own rebroadcast returning to us.
  /// A non-zero count is normal on a broadcast bearer; it climbing without
  /// bound means something is reflecting every frame we send.
  int get selfEchoDropped => _selfEchoDropped;
  int _selfEchoDropped = 0;

  /// Announce copies re-aired onto other interfaces, one per interface. A
  /// counter, not a log line each: on a station between a busy hub and a LAN
  /// it was hundreds of lines a minute and most of the app's log ring.
  int get announcesRebroadcast => _announcesRebroadcast;
  int _announcesRebroadcast = 0;

  /// Read-only view of every path entry — the transport engine's mirror sweep
  /// iterates this to push recently-updated entries to its client.
  Iterable<RnsPathEntry> get pathsView => _paths.values;
  Iterable<RnsPathEntry> get paths => _paths.values;
  // A relaying transport node only when it has a relay id AND isn't shedding
  // load. In passive mode it still announces/receives its own traffic.
  bool get isTransportNode => transportId != null && !_passive;

  @override
  void addInterface(RnsInterface iface) => _interfaces.add(iface);
  @override
  void removeInterface(RnsInterface iface) {
    _interfaces.removeWhere((i) => identical(i, iface));
    _quietAskedMs.remove(iface.label);
  }

  /// How many of our own destinations a client that comes in is told of.
  static const int greetMost = 16;

  /// Our own announces to the client on [label], and to it alone. A hub says
  /// where it is once an hour and its clients take one for a hub when it speaks:
  /// a program whose only hub is a small one of its owner's heard nothing for
  /// minutes, and gave it up. On a large one the first question to the station
  /// behind it waited 11 s for the way there (2026-12-29).
  @override
  void greet(String label) {
    final out = _ifaceByLabel(label);
    if (out == null || out.uplink || out.quiet) return;
    for (final raw in _ownAnnounce.values.take(greetMost).toList()) {
      out.send(raw);
    }
  }

  /// Originate a locally-produced packet on every interface (e.g. our own
  /// announce). Inbound relaying uses [ingest]'s rebroadcast instead.
  void sendOnAll(Uint8List raw) {
    for (final i in _interfaces) {
      // A quiet client (a browser on a gateway) gets only what is addressed
      // to it: its links' packets and answers to its own path requests.
      if (i.quiet) continue;
      i.send(raw);
    }
  }

  /// Our own announce of [destHash]: every local interface, and each shared
  /// hub ([RnsInterface.uplink]) at most once per [ownUplinkAnnounceGap], or
  /// never when [uplinks] is false.
  ///
  /// A hub rations announces per destination: one sooner than its rate
  /// target after the last is a violation, and past the grace it stops
  /// re-broadcasting that destination for target plus penalty, telling
  /// nobody (reference Transport.inbound). Measured 2026-10-15 on
  /// rns.wisco.network: a client announcing every 10 s was passed six times,
  /// then never again; this node re-announced every 30 s and was heard by
  /// no other client at all. XPRS.md 12.12.1: a station MUST NOT announce
  /// more often than the grace allows. The path is still learned from a
  /// muted announce, so path requests keep working; the first announce on a
  /// hub connection always goes, so a reconnect is reachable at once.
  void sendAnnounce(Uint8List raw, Uint8List destHash, {bool uplinks = true}) {
    final nowMs = DateTime.now().millisecondsSinceEpoch;
    final d = _hex(destHash);
    // Ours: a request for it is the host's to answer, never asked on.
    if (_own.add(d) && _own.length > _maxDiscoveries) {
      _ownAnnounce.remove(_own.first);
      _own.remove(_own.first);
    }
    _ownAnnounce[d] = raw;
    _noteName(raw);
    _paths.remove(d); // a path to ourselves, learned before, is none
    for (final i in _interfaces) {
      if (!i.uplink) {
        // A quiet client pays for every byte (a browser on a phone's data
        // plan): our announces reach it as the answer to its path request,
        // not as a stream. Measured 2026-11-27: an idle page received 20
        // announces a minute, 300 KB an hour, three times its own traffic.
        if (i.quiet) {
          final asked = _quietAskedMs[i.label];
          if (asked == null ||
              nowMs - asked > quietAnnounceWindow.inMilliseconds) {
            _quietAnnouncesHeld++;
            continue;
          }
        }
        i.send(raw);
        continue;
      }
      if (!uplinks) {
        _uplinkAnnouncesHeld++;
        continue;
      }
      final k = '${identityHashCode(i)}|$d';
      final last = _uplinkAnnouncedMs[k];
      if (last != null && nowMs - last < ownUplinkAnnounceGap.inMilliseconds) {
        _uplinkAnnouncesHeld++;
        continue;
      }
      _uplinkAnnouncedMs.remove(k);
      if (_uplinkAnnouncedMs.length >= 4096) {
        _uplinkAnnouncedMs.remove(_uplinkAnnouncedMs.keys.first);
      }
      _uplinkAnnouncedMs[k] = nowMs;
      i.send(raw);
    }
  }

  /// The shortest gap between two announces of one destination on one hub,
  /// for what we relay.
  Duration uplinkAnnounceGap = const Duration(hours: 1);

  /// The same for our own announces: an hour, as XPRS.md 12.12.1 asks.
  ///
  /// It was zero, and at our half-minute cadence the hub muted every
  /// destination we have. The reference keeps a record per DESTINATION
  /// (RNS Storage.check_and_update): an announce sooner than the interface's
  /// rate target is a violation, past the grace the destination is blocked
  /// until last + target + penalty, and at that cadence about one announce
  /// passes per block. Measured 2026-11-21 on rns.wisco.network: X3PTZM
  /// announced 52 times in 26 minutes on an uplink two hours old and a fresh
  /// client on the same hub received none, so no station could learn the
  /// archiver existed.
  ///
  /// The zero was there because a hub takes the newer of two copies even
  /// when it is longer, and older nodes lifted a LAN neighbour's announces
  /// onto the hubs every half minute (measured 2026-10-16). But the hub's
  /// record is per destination whoever sends the copy, so such a relay mutes
  /// us whatever our own cadence is: announcing fast never helped, and the
  /// relay is the thing to update. The first announce on a hub connection
  /// always goes ([sendAnnounce]), so a reconnect is reachable at once, and
  /// a muted announce still teaches the hub the path.
  Duration ownUplinkAnnounceGap = const Duration(hours: 1);
  final Map<String, int> _uplinkAnnouncedMs = {};

  /// How long after a path request a quiet client is sent our own announces:
  /// the answer to a request for one of our destinations is an announce of
  /// all of them, built a moment later ([onPathRequest]).
  Duration quietAnnounceWindow = const Duration(seconds: 10);
  final Map<String, int> _quietAskedMs = <String, int>{};
  int _quietAnnouncesHeld = 0;

  /// Announces of ours a quiet client was spared (see [sendAnnounce]).
  int get quietAnnouncesHeld => _quietAnnouncesHeld;

  /// Announces of ours a hub was spared (see [sendAnnounce]).
  int get uplinkAnnouncesHeld => _uplinkAnnouncesHeld;
  int _uplinkAnnouncesHeld = 0;

  // The interface label a given link's traffic flows on (link_id hex -> label),
  // learned from inbound link packets. A link is sticky to the path it was
  // established on, so its DATA/parts must go out ONLY there — broadcasting link
  // traffic on every interface multiplies our uplink load (e.g. 5 hubs => 5x),
  // which on a phone saturates the uplink and stalls a large Resource transfer.
  //
  // In the order of last use, either way; the one silent longest goes when it
  // is full. It took the first noted, and on a busy hub (8 link requests a
  // second) that was a link still in use: a login that waited 6 s for its
  // answer never got it, because a quiet client is sent nothing "on all"
  // (hub1, 2026-12-27).
  final Map<String, String> _linkIface = {};
  static int maxLinkIface = 4096;

  /// Record that link [linkId] is reachable on interface [via] (called for every
  /// inbound link-addressed packet).
  /// Which interface a link arrived on ('lan', 'ble', a hub name…), or null.
  /// An Archiver reads this: a peer that reached us over a direct link has no
  /// route to anywhere else, and that fact IS the policy.
  String? ifaceOfLink(Uint8List linkId) => _linkIface[_hex(linkId)];

  void noteLinkIface(Uint8List linkId, String via) {
    final k = _hex(linkId);
    final cur = _linkIface.remove(k);
    // A link's setup packets (LRPROOF/LRRTT) can arrive on MORE than one
    // interface — the request went out on all of them, so the peer may answer on
    // each. Keep the FASTEST interface, not merely the last one seen: otherwise a
    // slow/flaky hub copy arriving after the good LAN copy would flip subsequent
    // link DATA (GET_FILE, resource) onto the hub and the transfer would stall.
    final keep = cur != null && cur != via && _speedRank(cur) > _speedRank(via);
    if (cur == null && _linkIface.length >= maxLinkIface) {
      _linkIface.remove(_linkIface.keys.first);
    }
    _linkIface[k] = keep ? cur : via;
  }

  /// Send a locally-produced packet, routing LINK-addressed traffic on the single
  /// interface that link uses (if known); everything else goes on all interfaces.
  /// This is the right default for file/relay/lxmf link traffic — it keeps a big
  /// Resource transfer from being multiplied across every hub uplink.
  void sendLinkAware(Uint8List raw) {
    final p = RnsPacket.parse(raw);
    if (p != null) {
      // Established link traffic: stick to the interface that link flows on.
      if (p.destType == RnsDestType.link) {
        final k = _hex(p.destHash);
        final label = _linkIface.remove(k);
        if (label != null) {
          _linkIface[k] = label; // used just now
          final iface = _ifaceByLabel(label);
          if (iface != null) {
            iface.send(raw);
            return;
          }
        }
      }
      // The proof of a single packet to us: back where that came from.
      if (p.packetType == RnsPacketType.proof && p.destType == RnsDestType.single) {
        final iface = _ifaceByLabel(_proofOfOwn.remove(_hex(p.destHash)) ?? '');
        if (iface != null && !iface.announceOnly) {
          iface.send(raw);
          return;
        }
      }
      // Transport-addressed (HEADER_2) traffic — e.g. a LINKREQUEST to a remote
      // destination — must go out ONLY on the interface where that dest's path
      // was learned, exactly like reference RNS (Transport.outbound sends on
      // path.receiving_interface). Broadcasting it on every hub emits duplicate
      // copies with the same packet hash; RNS's dedup at intermediate nodes can
      // then drop the copy travelling the good route before it reaches the
      // holder, so the link never establishes even with a valid path.
      if (p.headerType == RnsHeaderType.header2) {
        final path = pathFor(p.destHash);
        if (path != null) {
          final iface = _ifaceByLabel(path.via);
          if (iface != null) {
            iface.send(raw);
            return;
          }
        }
      }
      // A HEADER_1 link REQUEST (destType single) normally goes out on ALL
      // interfaces (below): the handshake must round-trip, and a shared-medium
      // LAN can be ASYMMETRIC (A's subnet broadcasts reach B but not vice-versa
      // — AP broadcast filtering), so pinning to the LAN could black-hole it.
      // EXCEPTION: a top-rank (≥4) interface is a dedicated point-to-point pipe
      // — a WiFi-Direct P2P link — which is symmetric by construction and has no
      // hub fallback to preserve. Pin the request to it so the RESPONDER hears
      // it over that link and confirms the link's large MTU; otherwise the peer
      // accepts a duplicate that arrived over a 500-MTU medium first and the two
      // ends disagree on MTU, stalling the resource transfer.
      if (p.destType == RnsDestType.single) {
        final path = pathFor(p.destHash);
        if (path != null && _speedRank(path.via) >= 4) {
          final iface = _ifaceByLabel(path.via);
          if (iface != null) {
            iface.send(raw);
            return;
          }
        }
      }
    }
    sendOnAll(raw);
  }

  RnsPathEntry? pathFor(Uint8List destHash) => _paths[_hex(destHash)];
  bool hasPath(Uint8List destHash) => _paths.containsKey(_hex(destHash));

  /// The hardware MTU of the interface a packet to [destHash] would leave on —
  /// used by the link initiator to offer a larger link MTU (RNS link MTU
  /// discovery / Transport.next_hop_interface_hw_mtu). Falls back to [kRnsMtu]
  /// when no path/interface is known (i.e. no discovery).
  int nextHopInterfaceHwMtu(Uint8List destHash) {
    final path = pathFor(destHash);
    if (path == null) return kRnsMtu;
    return _ifaceByLabel(path.via)?.hardwareMtu ?? kRnsMtu;
  }

  /// HW MTU of the interface labelled [via] (the one a packet just arrived on) —
  /// used by the responder to cap the link MTU it confirms to what its return
  /// path can carry. Falls back to [kRnsMtu] for unknown labels.
  int hwMtuForVia(String via) => _ifaceByLabel(via)?.hardwareMtu ?? kRnsMtu;

  /// Originate a single connectionless DATA packet addressed to [destHash]
  /// (already-encrypted [data]), routed via our path table: HEADER_2 to the
  /// next-hop transport node if we hold one, else HEADER_1 broadcast for the
  /// directly-attached hub to forward toward the destination. Used for
  /// connectionless app delivery to a SINGLE destination (e.g. a circles
  /// rendezvous join request) WITHOUT a link handshake — one packet, so it
  /// survives an asymmetric inbound far better than a 3-way link setup.
  void sendDataTo(Uint8List destHash, Uint8List data,
          {int context = RnsContext.none}) =>
      _sendConnectionless(destHash, data,
          context: context, destType: RnsDestType.single);

  /// Send one connectionless PLAIN packet to [destHash] — no link, no handshake,
  /// no Reticulum-layer encryption (the payload carries its own, e.g. an NPD
  /// probe encrypted to the peer's NOSTR key).
  ///
  /// Routes multi-hop exactly like any other packet: when we hold a path with a
  /// next hop, this goes out HEADER_2 transport-addressed, and a transport node's
  /// [_maybeForward] relays it while [_forwardToward] preserves the dest type.
  /// With no known path it falls back to a HEADER_1 broadcast, which only
  /// reaches directly-attached neighbours.
  void sendPlainTo(Uint8List destHash, Uint8List data,
          {int context = RnsContext.none}) =>
      _sendConnectionless(destHash, data,
          context: context, destType: RnsDestType.plain);

  void _sendConnectionless(Uint8List destHash, Uint8List data,
      {required int context, required int destType}) {
    final path = _paths[_hex(destHash)];
    final toTransport = path?.nextHop != null;
    final pkt = RnsPacket(
      destHash: destHash,
      data: data,
      headerType:
          toTransport ? RnsHeaderType.header2 : RnsHeaderType.header1,
      transportType: toTransport
          ? RnsTransportType.transport
          : RnsTransportType.broadcast,
      destType: destType,
      packetType: RnsPacketType.data,
      context: context,
      transportId: toTransport ? path!.nextHop : null,
    );
    // The path says which interface leads there; write the packet on that one
    // and nothing else. Writing it on every interface (the old behaviour) put
    // each chunk of a file on every hub uplink, the LAN and BLE at once: five
    // copies for one destination, four of them wasted, and on a metered or
    // shared bearer paid for. Only with no path at all is a broadcast the
    // right answer, since then a directly attached neighbour may forward it.
    final out = path == null ? null : _ifaceByLabel(path.via);
    if (out != null) {
      out.send(pkt.pack());
    } else {
      sendOnAll(pkt.pack());
    }
  }

  /// Diagnostic: the routing details of our path to [destHash] (next hop, the
  /// interface we'd forward on, hops, age). Null if we hold no path.
  Map<String, dynamic>? pathInfo(Uint8List destHash) {
    final e = _paths[_hex(destHash)];
    if (e == null) return null;
    return {
      'nextHop': e.nextHop == null ? null : _hex(e.nextHop!),
      'via': e.via,
      'hops': e.hops,
      'ageMs': DateTime.now().millisecondsSinceEpoch - e.updatedMs,
      'identity': _hex(e.identity.hash),
    };
  }

  /// Diagnostic: labels of the live interfaces (the hubs/links we forward on).
  List<String> get interfaceLabels => [for (final i in _interfaces) i.label];

  // ── Path requests (pull path-finding) ───────────────────────────────────
  // The well-known RNS path-request destination: PLAIN "rnstransport.path.request"
  // → truncated_hash(name_hash). Asking this destination for a path is the PULL
  // half of RNS path-finding: a peer (or a hub the target is a local client of)
  // answers with the target's announce (context PATH_RESPONSE), which ingest()
  // learns as an ordinary announce. This reaches a destination whose announce
  // never passively flooded to us (busy/asymmetric public hubs) — the hub the
  // target is directly attached to answers on our direct link.
  static final Uint8List _pathRequestDest = RnsCrypto.truncatedHash(
      RnsDestination.nameHash('rnstransport', ['path', 'request']));

  /// True when [raw] is a path-request packet (PLAIN/DATA to the well-known
  /// path-request destination). Interfaces use this to treat path requests as
  /// DISCOVERY (broadcast like an announce) rather than data.
  static bool isPathRequest(Uint8List raw) {
    if (raw.length < 18) return false;
    if ((raw[0] & 0x03) != RnsPacketType.data) return false;
    for (var i = 0; i < 16; i++) {
      if (raw[2 + i] != _pathRequestDest[i]) return false;
    }
    return true;
  }

  /// Called (rate-limited) with the requested destination hash of an inbound
  /// path request. The host answers by re-announcing when the dest is its own.
  void Function(Uint8List destHash)? onPathRequest;

  /// A path was learned, replaced or repointed. The transport isolate mirrors
  /// paths to the main isolate on this, not by sweeping the table on a clock.
  void Function(RnsPathEntry e)? onPathChanged;
  /// When each destination's path request was last handed up, so the same
  /// one is handed up at most once in 2 s. Per destination, never one clock
  /// for all: a node on a public hub hears others' requests every second,
  /// and a request for its own destination always fell inside the window
  /// another one had opened, so nobody could ever ask it for a path (a
  /// browser's link to a phone's or a desktop's xprs/wapp, 2026-12-11).
  final Map<String, int> _pathAskedAt = {};
  final Random _rng = Random.secure();

  // ── Asking for a path costs the whole radio ──────────────────────────────
  //
  // A path request is a broadcast on EVERY interface. It is cheap on a hub
  // uplink and it is the entire medium on Bluetooth, so the cost of asking has
  // to be paid once, not on every attempt by every subsystem that wants the
  // same peer.
  //
  // Measured on two phones with no internet: the same six destinations were
  // requested six times every twelve milliseconds, for hours. The node held 49
  // DHT peers cached from when it had Wi-Fi, none of them reachable over the one
  // radio it had left, and every subsystem that wanted one asked again on every
  // pass. That storm pegged a full core on both phones (load average 21 on the
  // weaker one), starved the beacon down to one per 75 seconds, drowned the
  // advert channel, and flooded the log ring so hard it only held two minutes of
  // history. Nothing was delivered while it ran.
  //
  // So the answer is remembered — including the silence, which is the common
  // case (docs/performance.md, "cache the miss, not just the hit"). One ask per
  // destination, then a doubling wait while nobody answers, cleared the moment a
  // path lands.
  final Map<String, _AskState> _asked = {};

  /// First wait after an unanswered ask. A path response from a live neighbour
  /// arrives in well under a second, so this is already generous.
  static const int _askBackoffMinMs = 15 * 1000;

  /// Ceiling on the doubling. A peer that has not answered in five minutes is
  /// not one more request away.
  static const int _askBackoffMaxMs = 5 * 60 * 1000;

  /// Total asks per minute across every destination, whatever the callers do.
  /// The radio is shared with everything else this device says.
  static const int _askesPerMinute = 20;
  final List<int> _askAt = [];

  int _askSuppressed = 0;

  /// Path requests held back by the backoff (diagnostics).
  int get pathRequestsSuppressed => _askSuppressed;

  /// A path arrived: forget the backoff so the next genuine need asks at once.
  void _clearAsk(String key) => _asked.remove(key);

  /// Ask the network for a path to [destHash]. Best-effort, fire-and-forget;
  /// the response arrives asynchronously as a PATH_RESPONSE announce.
  ///
  /// Rate-limited per destination and globally — see [_asked]. Pass
  /// [force] for a request a person is waiting on (a delivery that just failed),
  /// which still respects the global cap but ignores the per-destination wait.
  void requestPath(Uint8List destHash, {bool force = false}) {
    if (_interfaces.isEmpty) return;
    final key = _hex(destHash);
    final nowMs = DateTime.now().millisecondsSinceEpoch;

    final st = _asked[key];
    if (st != null && !force && nowMs < st.nextMs) {
      _askSuppressed++;
      return;
    }
    final waitMs = st == null
        ? _askBackoffMinMs
        : (st.waitMs * 2 > _askBackoffMaxMs ? _askBackoffMaxMs : st.waitMs * 2);
    _asked[key] = _AskState(nextMs: nowMs + waitMs, waitMs: waitMs);
    if (_asked.length > 512) _asked.remove(_asked.keys.first);
    // Paced, not sent in a burst. A reference hub treats a client asking
    // faster than three a second (on a connection under two hours old) as
    // ingress limited, and stops answering it: measured on
    // rns.wisco.network, a node that asked for 60 paths and then for one it
    // knew the hub held got no answer in 40 s, against 0.8 s without the
    // burst. This node asks for dozens at start-up. One every
    // [pathRequestPace]; the rest wait their turn.
    //
    // The global cap queues rather than refuses, up to a minute's worth. It
    // used to refuse, and a node that asks twenty paths a minute for its own
    // overlay refused nearly every other ask: a station's beacon named where
    // to write to it every minute and its path was asked for once in eight
    // (measured 2026-10-16). A forced ask (somebody is waiting) goes first.
    // Somebody waits for it now: to the front, also when it is in the line
    // already for nobody in particular. A phone's line is never empty: the
    // address of a film's only source, asked for at its end, left 26 s later,
    // when the player had stopped waiting for it (TANK2, 2026-12-28).
    if (force) _askQueue.removeWhere((d) => _eq(d, destHash));
    if (!_askQueue.any((d) => _eq(d, destHash))) {
      if (_askQueue.length >= _askesPerMinute) {
        if (!force) {
          _askSuppressed++;
          return;
        }
        _askNow.remove(_hex(_askQueue.removeLast()));
        _askSuppressed++;
      }
      if (force) {
        _askQueue.insert(0, destHash);
        _askNow.add(key);
        // Sooner than the timer set for the others of a full minute.
        _askTimer?.cancel();
        _askTimer = null;
      } else {
        _askQueue.add(destHash);
      }
    }
    _askPump();
  }

  /// The gap between two path requests leaving this node.
  Duration pathRequestPace = const Duration(milliseconds: 600);
  final List<Uint8List> _askQueue = [];

  /// The waiting ones somebody waits for: held to the pace, not to the cap of
  /// a minute, which the asks nobody waits for use up.
  final Set<String> _askNow = {};
  int _askLastMs = 0;
  Timer? _askTimer;

  void _askPump() {
    if (_askQueue.isEmpty || _askTimer != null) return;
    final nowMs = DateTime.now().millisecondsSinceEpoch;
    _askAt.removeWhere((t) => nowMs - t > 60000);
    var wait = _askLastMs + pathRequestPace.inMilliseconds - nowMs;
    final head = _hex(_askQueue.first);
    if (_askAt.length >= _askesPerMinute && !_askNow.contains(head)) {
      final free = _askAt.first + 60000 - nowMs + 1;
      if (free > wait) wait = free;
    }
    if (wait > 0) {
      _askTimer = Timer(Duration(milliseconds: wait), () {
        _askTimer = null;
        _askPump();
      });
      return;
    }
    _askLastMs = nowMs;
    _askAt.add(nowMs);
    _askNow.remove(head);
    _sendPathRequest(_askQueue.removeAt(0));
    _askPump();
  }

  void _sendPathRequest(Uint8List destHash) {
    // One tag PER INTERFACE. A transport answers a path request once per
    // tag and drops later copies as duplicates. With one tag on every hub
    // and the LAN, a neighbour that is a transport node on the same hubs
    // forwarded our request too, its copy reached the station's hub first,
    // and the hub answered the neighbour, not us: the path came back four
    // hops long through another hub, and the hub's own two-hop answer never
    // came (measured 2026-10-15, desktop and phone on rns.wisco.network).
    // A tag of our own on each interface gets each its own answer.
    //
    // The clients of this node's own hub share one: none of them is a hub
    // that could be asked twice, and all their copies leave together. A stamp
    // for each of them was 1,400 a minute on a hub of 70 clients asking its
    // 20 paths, two thirds of a core day and night (measured 2026-12-23).
    final clients = <RnsInterface>[];
    for (final iface in [..._interfaces]) {
      if (!iface.uplink && iface.speedRank == 2) {
        clients.add(iface);
      } else {
        _askOn([iface], destHash);
      }
    }
    if (clients.isNotEmpty) _askOn(clients, destHash);
    log?.call('path request -> ${_hex(destHash)}');
  }

  /// One path request, one tag, one stamp, on each of [ifaces].
  void _askOn(List<RnsInterface> ifaces, Uint8List destHash) {
    final tag = Uint8List(16);
    for (var i = 0; i < 16; i++) {
      tag[i] = _rng.nextInt(256);
    }
    void emit(Uint8List? stamp) {
      for (final iface in ifaces) {
        _emitPathRequest(iface, destHash, tag, stamp);
      }
    }

    // Only where a node may insist on it: a hub, and the clients of our own.
    // The LAN and the radios carry our own overlay, which does not check, and
    // a node there that asks on makes a request of its own: the stamp went
    // nowhere, at 57,000 hashes each (a third of a phone's core, on battery,
    // 2026-12-25).
    if (!RnsStamps.stampPathRequests ||
        !ifaces.any(_stampsMatterOn)) {
      return emit(null);
    }
    // Reticulum 1.6 stamps each request for its destination and tag; a
    // 1.6.2 hub drops one without. Found off the UI isolate (about 57,000
    // hashes); sent unstamped if none turns up, as the old form still
    // reaches nodes that do not enforce.
    pathRequestStamps++;
    final sent = RnsStamps.generate(
            RnsStamps.pathRequestMaterial(destHash, tag),
            RnsStamps.pathRequestValue,
            maxRounds: 1 << 23)
        .then(emit, onError: (Object _) => emit(null));
    _stamping.add(sent);
    sent.whenComplete(() => _stamping.remove(sent));
  }

  /// Whether path requests on [i] are stamped, and may be required to be: a
  /// hub, the clients of our own; not the LAN or a radio.
  static bool _stampsMatterOn(RnsInterface? i) =>
      i == null || i.uplink || i.speedRank == 2;

  /// Stamps looked for since start: the dear part of asking for a path.
  int pathRequestStamps = 0;

  final Set<Future<void>> _stamping = {};

  /// Completes when every path request still being stamped has gone out.
  Future<void> get pathRequestsSent => Future.wait([..._stamping]);

  void _emitPathRequest(
      RnsInterface iface, Uint8List destHash, Uint8List tag, Uint8List? stamp) {
    if (!_interfaces.contains(iface)) return; // removed while stamping
    {
      // transport-enabled form: dest_hash(16) + our_transport_id(16) + tag(16)
      // [+ 0xC1 0x00 + stamp(14)].
      final data = BytesBuilder();
      data.add(destHash);
      // On the LAN our own question carries no transport id, which tells it
      // from one asked for somebody else (RnsLanInterface.isAskForAnother).
      data.add((iface.label == 'lan' ? null : transportId) ?? Uint8List(16));
      data.add(tag);
      if (stamp != null) {
        data.add(const [RnsStamps.extMarker, 0x00]);
        data.add(stamp);
      }
      final pkt = RnsPacket(
        destHash: _pathRequestDest,
        data: data.toBytes(),
        headerType: RnsHeaderType.header1,
        transportType: RnsTransportType.broadcast,
        destType: RnsDestType.plain,
        packetType: RnsPacketType.data,
        context: RnsContext.none,
        hops: 0,
      );
      iface.send(pkt.pack());
    }
  }

  /// A path we routed on did not deliver. Forget it and go looking again.
  ///
  /// Nothing else in this table learns from failure. A path is installed by an
  /// announce and replaced only by a better announce, so a route that has died
  /// — the classic case is a phone that was on Wi-Fi when we learned it and is
  /// now on Bluetooth only — stays installed and every message to that peer is
  /// posted into it. Observed on device: a peer one BLE hop away, addressed
  /// through a 5-hop internet hub for fifty minutes, seven deliveries timed out
  /// in a row, and the hub route was still there because no announce had come
  /// to displace it (it could not: the peer had no internet left to announce
  /// over, and its Bluetooth announces lost the rank comparison).
  ///
  /// So delivery failure is evidence, and this is where it lands: drop the
  /// entry, drop the identity pin that would re-point siblings back at the same
  /// dead interface, and ask the network again. A peer in the room answers the
  /// path request over the radio we actually share with it, and the fresh
  /// announce installs a path that works. Costs one path request; a wrong guess
  /// is repaired by the next announce.
  ///
  /// Returns true when something was actually forgotten.
  bool pathFailed(Uint8List destHash, {String reason = ''}) {
    final key = _hex(destHash);
    final entry = _paths.remove(key);
    if (entry != null) {
      final idHex = _hex(entry.identity.hash);
      _identityFastVia.remove(idHex);
      // Siblings of the same peer point at the same dead interface, and the
      // next send would pick one of them. Take them all down together.
      _paths.removeWhere(
          (_, e) => _hex(e.identity.hash) == idHex && e.via == entry.via);
      log?.call('path ${key.substring(0, 8)} via ${entry.via} '
          '(${entry.hops} hops) dropped after failure'
          '${reason.isEmpty ? "" : ": $reason"} — asking again');
    }
    // A person is waiting on THIS one, and the route we had is gone: it jumps
    // the per-destination backoff (the global cap still applies).
    requestPath(destHash, force: true);
    return entry != null;
  }

  /// Whether the interface with [label] is announce-only (discovery, no data).
  /// Unknown labels (e.g. a removed interface) are treated as data-capable so a
  /// stale entry is never wrongly preferred or dropped.
  bool _isAnnounceOnly(String label) {
    for (final i in _interfaces) {
      if (i.label == label) return i.announceOnly;
    }
    return false;
  }

  // Fastest data-capable interface we've heard each identity's announces on
  // (identityHex -> interface label). Lets a dest whose own (broadcast) announce
  // was lost still route over the LAN when a SIBLING dest of the same node was
  // heard there — co-located transfer no longer depends on every dest's beacon.
  // The fastest data-capable interface we have RECENTLY heard an identity on.
  // This is a claim about where a peer *is*, so it must expire: a peer that
  // leaves the LAN (phone moves to cellular / another AP) is no longer reachable
  // there, and a stale pin silently black-holes every packet we send it — the
  // rank rule in the path logic refuses to replace a "fast" LAN path with the
  // slower hub path we can actually reach it on, so the pin never self-heals and
  // the peer stays unreachable until the app restarts.
  final Map<String, _FastVia> _identityFastVia = {};

  /// A pin is trusted only while the peer keeps being heard on that interface.
  /// Must comfortably exceed the slowest announce cadence (5 min on battery /
  /// cellular) so a quiet-but-present LAN peer is not demoted for merely being
  /// slow to re-announce.
  static const int _fastViaTtlMs = 12 * 60 * 1000;

  /// Announces of this identity heard on a SLOWER medium with not one on the
  /// pinned interface in between. The peer has almost certainly left that
  /// medium. Heals faster than the wall-clock TTL when announces are frequent.
  /// A false demote is cheap (traffic takes the hub — slower but WORKING) while
  /// a false pin is a black hole, so this deliberately errs toward demoting.
  static const int _fastViaMaxMisses = 4;

  int _speedRank(String label) {
    for (final i in _interfaces) {
      if (i.label == label) return i.speedRank;
    }
    return 2;
  }

  /// Public speed-rank of the interface labelled [label] (2 if unknown).
  int speedRankOf(String label) => _speedRank(label);

  /// Repoint every path of [idHex] that a now-stale pin had aimed at
  /// [staleVia] onto [newVia] — the interface we are actually still hearing the
  /// peer on.
  ///
  /// Dropping the pin is NOT sufficient on its own: the path entries it already
  /// wrote still say `via: <fast medium>`, and the same-capability rank rule
  /// below refuses to replace a faster-ranked entry with a slower-ranked one. So
  /// the dead LAN path would outrank — and keep shadowing — the live hub path
  /// forever. Every destination of an identity shares one next hop (see
  /// [nextHopForIdentity]), so repointing them all is sound.
  void _demoteIdentityPaths(String idHex, String staleVia, String newVia,
      Uint8List? newNextHop, int newHops, int nowMs) {
    for (final e in _paths.values) {
      if (e.via != staleVia) continue;
      if (_hex(e.identity.hash) != idHex) continue;
      e.via = newVia;
      e.nextHop = newNextHop;
      e.hops = newHops;
      e.updatedMs = nowMs;
      onPathChanged?.call(e);
    }
  }

  /// A duplicate announce arrived on interface [via]. The dedup hash ignores
  /// hops/header/transportId, so this is the normal fate of the second copy of
  /// EVERY announce a co-located peer sends (LAN broadcast + hub rebroadcast
  /// race). It must therefore carry the same path-learning weight as a fresh
  /// announce — the old version repointed one destination and nothing else,
  /// which let the hub-first race starve the identity pin: pin.misses grew on
  /// every hub-first announce, hit the limit, and _demoteIdentityPaths rewrote
  /// LIVE LAN paths onto the hub with a non-null nextHop. The next LXMF link
  /// request then went out HEADER_2 on the hub uplink alone, and the hub does
  /// not cross-forward between clients: a silent black hole, healed only by the
  /// 90s LAN beacon — the exact 0.6s/30-60s flip-flop observed on device.
  ///
  /// No signature re-verify (identical signed packet) and no rebroadcast.
  ///
  /// Returns true when this copy has been dealt with. FALSE asks the caller to
  /// run the full ingest instead — the one case being a destination we hold no
  /// path for at all, where the shortcut has nothing to upgrade and dropping
  /// the copy would leave the peer unreachable until its next announce. That
  /// matters after [pathFailed] has just dropped a dead route: the copies still
  /// arriving are the fastest way to get a working one back.
  bool _maybeUpgradePath(RnsPacket p, String via) {
    if (p.packetType != RnsPacketType.announce) return true;
    if (_isAnnounceOnly(via)) return true; // can't carry data — never a path
    final key = _hex(p.destHash);
    if (_own.contains(key)) return true; // ours: never a path (see ingest)
    final existing = _paths[key];
    if (existing == null) return false; // nothing to upgrade — ingest it fully
    // Its interface is gone (a client that reconnected): ingest it fully.
    if (_ifaceByLabel(existing.via) == null) return false;
    final idHex = _hex(existing.identity.hash);
    final nowMs = DateTime.now().millisecondsSinceEpoch;

    // The peer IS still on the pinned interface — a copy straight from it
    // proves it. Refresh the pin's liveness even when nothing needs repointing,
    // so hub-first races stop accumulating misses toward a false demotion.
    final direct = p.hops == 0; // straight from the peer
    final pin = _identityFastVia[idHex];
    if (pin != null && pin.label == via && direct) {
      pin.heardMs = nowMs;
      pin.misses = 0;
    }

    if (existing.via == via) return true;
    if (_isAnnounceOnly(existing.via)) return true; // handled by the main path logic
    // A peer we hear DIRECTLY (hops 0 — it is our own neighbour on this
    // interface) beats one reached through somebody else, whatever the medium
    // ranks. Speed decides between paths of equal directness; it must not
    // decide between "arrives" and "does not". A phone with no internet, heard
    // over Bluetooth right next to us, was addressed through an internet hub —
    // because tcp outranks ble — and every message to it timed out while the
    // device sat there announcing itself a metre away.
    final existingDirect = existing.hops <= 1;
    // Never trade a neighbour we hear ourselves for a relayed copy of it, however
    // fast the relay's medium: the relay may have no way to reach that peer at
    // all (a Bluetooth-only phone, bridged onto the hubs by us).
    if (!direct && existingDirect) return true;
    // Between two relayed copies, fewer hops first: the medium is only the
    // first hop's (see the same rule in the full ingest below). Speed decides
    // between two direct hearings, and between relayed copies of one length.
    final newHops = p.hops + 1;
    final bool upgrade;
    if (direct != existingDirect) {
      upgrade = direct;
    } else if (!direct && newHops != existing.hops) {
      upgrade = newHops < existing.hops;
    } else {
      upgrade = _speedRank(via) > _speedRank(existing.via);
    }
    if (!upgrade) return true;
    final nextHop =
        p.headerType == RnsHeaderType.header2 ? p.transportId : null;
    log?.call('path ${key.substring(0, 8)} ${existing.via} -> $via '
        '(rank ${_speedRank(existing.via)}->${_speedRank(via)}, '
        '${direct && !existingDirect ? "direct beats transported" : "upgrade"})');
    _paths.remove(key);
    _paths[key] = RnsPathEntry(
      destHash: existing.destHash,
      identity: existing.identity,
      publicKey: existing.publicKey,
      appData: existing.appData,
      signedAppData: existing.signedAppData,
      hops: p.hops + 1,
      via: via,
      nextHop: nextHop,
      updatedMs: nowMs,
      announceData: transportId != null ? p.data : existing.announceData,
    );
    onPathChanged?.call(_paths[key]!);
    if (_pathWaiters.isNotEmpty) _answerWaiters(key);
    // And the identity-level work a fresh announce would have done: pin the
    // fast interface and pull every sibling destination of this peer onto it,
    // so the NEXT link request (which follows its own dest's path) goes local.
    // Only for a peer heard directly, as there: a server that passes a hub's
    // client on over the LAN made that client a neighbour here, and a film's
    // only source was spoken to on a wire it is not on (TANK2, 2026-12-28).
    if (direct &&
        (pin == null ||
            _speedRank(via) > _speedRank(pin.label) ||
            !existingDirect)) {
      _identityFastVia[idHex] = _FastVia(via, nowMs);
      for (final e in _paths.values) {
        if (_hex(e.identity.hash) == idHex &&
            _speedRank(via) > _speedRank(e.via)) {
          e.via = via;
          e.nextHop = null;
          e.hops = 1;
          e.updatedMs = nowMs;
          onPathChanged?.call(e);
        }
      }
    }
    // (The isolate mirror learns these through [onPathChanged].)
    return true;
  }

  /// The next-hop transport for reaching [identity]'s destinations. A peer
  /// announces one destination (e.g. its chat dest), but every destination of
  /// that identity is reached via the same next hop, so we look up by identity.
  /// Returns null when the peer is a direct neighbour (single hop) or unknown.
  Uint8List? nextHopForIdentity(RnsIdentity identity) {
    final want = _hex(identity.hash);
    for (final e in _paths.values) {
      if (_hex(e.identity.hash) == want) return e.nextHop;
    }
    return null;
  }

  /// Ingest an inbound packet that arrived on interface [via]. Validates
  /// announces, updates the path table, and (if a transport node) rebroadcasts
  /// the announce onto the other interfaces. Returns the validated announce or
  /// null.
  Future<RnsAnnounce?> ingest(RnsPacket p, String viaArg) async {
    // OUR OWN REBROADCAST, COMING BACK. A transport node re-airs announces
    // tagged with its own transport id; on a broadcast bearer (LAN UDP) that
    // frame can return to us — reflected by the access point, or arriving from
    // an address the loopback filter does not recognise as ours. Learning from
    // it installs a path to somebody else whose NEXT HOP IS US, and every
    // packet for that destination is then addressed to ourselves and goes
    // nowhere. Measured on the bench: a phone promoted to a transport node
    // routed a peer on another network "via lan, 3 hops, next hop = itself",
    // held 140 messages for relay, and delivered none. A path through
    // ourselves is never a path.
    final selfId = transportId;
    // Only an ANNOUNCE can be our own rebroadcast coming back. Any other
    // packet that names us as its transport id was addressed THROUGH us (a
    // link request from a client behind us) and is ours to forward: dropping
    // those here made this node forward no client's link at all.
    if (selfId != null &&
        p.packetType == RnsPacketType.announce &&
        p.headerType == RnsHeaderType.header2 &&
        p.transportId != null &&
        _eq(p.transportId!, selfId)) {
      _selfEchoDropped++;
      return null;
    }
    // It passes on for others: a relayed announce, or a question under its own
    // transport id.
    if (p.packetType == RnsPacketType.announce
        ? p.headerType == RnsHeaderType.header2
        : p.destType == RnsDestType.plain &&
            p.data.length >= 48 &&
            _eq(p.destHash, _pathRequestDest) &&
            p.data.sublist(16, 32).any((b) => b != 0)) {
      if (!_relays.contains(viaArg) && (_ifaceByLabel(viaArg)?.client ?? false)) {
        if (_relays.length > 1024) _relays.clear();
        _relays.add(viaArg);
      }
    }
    // Dedup by packet hash (RNS uses the same hashable-part scheme).
    final ph = _hex(p.packetHash());
    if (_seenPackets.contains(ph)) {
      // A node sends the SAME announce packet on all of its interfaces, and the
      // announce hash deliberately excludes hops/headerType/transportId — so the
      // origin's LAN broadcast and the hub's rebroadcast of it are ONE hash, and
      // whichever lands first wins the full ingest. The second copy must still
      // be able to do everything path learning needs (repoint the path, refresh
      // the identity pin, upgrade siblings) or a hub-first race leaves the peer
      // routed through a hub that never cross-forwards — the 30-60s message
      // black hole observed live between two devices ON THE SAME LAN.
      // A copy we can still learn from: only when there is nothing at all for
      // this destination does it fall through to the full (verifying) ingest.
      if (_maybeUpgradePath(p, viaArg)) return null;
    }
    // NOTE the hash is remembered only once the packet is actually PROCESSED
    // (forwarded, or validated as an announce). Remembering it up front poisoned
    // the slot: when the first copy was shed by the flood budget or the verify
    // ceiling, the sibling copy on the other interface was treated as "already
    // seen" and the announce was lost on BOTH interfaces until the next cycle.
    void remember() {
      _seenPackets.add(ph);
      if (_seenPackets.length > 8192) {
        _seenPackets.remove(_seenPackets.first);
      }
    }

    if (p.packetType != RnsPacketType.announce) {
      // Answer path requests aimed at one of OUR destinations: between two
      // Dart nodes (no reference transport node in the middle) nobody else
      // will, and without an answer a LAN peer that missed our periodic
      // announce simply cannot open a link to us until the next one — up to 5
      // minutes on battery. The host decides whether the dest is ours and
      // re-announces; we only rate-limit and hand it up.
      if (p.packetType == RnsPacketType.data &&
          p.destType == RnsDestType.plain &&
          _eq(p.destHash, _pathRequestDest) &&
          p.data.length >= 16) {
        remember();
        // Reticulum 1.6: nothing past the stamped form, and, when enforced,
        // a stamp worth the cost (Transport.inbound, path requests).
        if (p.data.length > 64) return null;
        if (RnsStamps.enforcePathRequests &&
            _stampsMatterOn(_ifaceByLabel(viaArg)) &&
            !RnsStamps.pathRequestStamped(p.data)) {
          return null;
        }
        final wanted = Uint8List.sublistView(p.data, 0, 16);
        // A hub and a quiet client get the answer alone. On the LAN and on
        // radio the host also announces the rest, so one request there
        // resolves every service.
        final asker = _ifaceByLabel(viaArg);
        final answered = _answerOwn(wanted, viaArg);
        if (!answered && (asker?.quiet ?? false)) {
          _quietAskedMs[viaArg] = DateTime.now().millisecondsSinceEpoch;
        }
        final cb = onPathRequest;
        if (cb != null &&
            !(answered && asker != null && (asker.uplink || asker.quiet))) {
          final nowMs = DateTime.now().millisecondsSinceEpoch;
          final key = _hex(wanted);
          if (nowMs - (_pathAskedAt[key] ?? 0) > 2000) {
            if (_pathAskedAt.length >= 512) {
              _pathAskedAt.removeWhere((_, at) => nowMs - at > 2000);
            }
            _pathAskedAt[key] = nowMs;
            cb(wanted);
          }
        }
        // And, as a TRANSPORT node, answer for destinations we merely KNOW.
        // This is what makes a transport node useful to the stations attached
        // to it: they ask "who has X", and a node holding a path to X replies
        // on their behalf, so X becomes reachable to a neighbour that never
        // heard X's own announce. Reticulum routes on announce-derived hop
        // memory, not on addresses, so the answer is the ORIGINAL announce
        // replayed with our transport id: the asker then addresses X through
        // us, and our _maybeForward carries it the rest of the way.
        _answerPathRequestForOthers(wanted, viaArg);
        // And for one we do NOT know: ask on, and answer the asker when the
        // path comes back (path discovery, as Reticulum's transport nodes
        // do). Without it a client of one hub could never reach a client of
        // another: the hubs pass on no client's announces, and the request
        // stopped at the first node that had not heard the destination
        // (bench 2026-12-08: a reader behind archiver T could not reach the
        // phone holding a file, a client of archiver S, T's own hub).
        _discoverFor(wanted, viaArg, p.data.length >= 48 ? Uint8List.sublistView(p.data, 32, 48) : null);
        return null;
      }
      remember();
      if (p.packetType == RnsPacketType.data &&
          p.destType == RnsDestType.single &&
          _own.contains(_hex(p.destHash))) {
        _noteProof(_proofOfOwn, p, viaArg);
      }
      // As a transport node, forward link/resource traffic that isn't for us —
      // unless we've dropped to passive (leaf) mode to shed CPU load.
      final fwd = transportId != null && !_passive && _maybeForward(p, viaArg);
      if (!fwd && p.packetType == RnsPacketType.linkRequest && p.headerType == RnsHeaderType.header2) {
        // Once a minute per destination, with how many since: a peer that
        // keeps retrying a link through us sent ~100 a second on TANK2's LAN
        // (2026-12-15) and this line was the whole log ring
        // (docs/performance.md 8.10).
        final dest = _hex(p.destHash).substring(0, 8);
        final now = DateTime.now().millisecondsSinceEpoch;
        final seen = _unforwardedLogged[dest];
        if (seen == null || now - seen.$1 >= 60000) {
          final tid = p.transportId;
          final more = seen == null || seen.$2 == 0 ? '' : ', ${seen.$2} more since';
          log?.call('link request to $dest via $viaArg: '
              'not forwarded (for us: ${tid != null && transportId != null && _eq(tid, transportId!)}, '
              'path: ${_paths.containsKey(_hex(p.destHash))}, passive: $_passive$more)');
          _unforwardedLogged.remove(dest);
          _unforwardedLogged[dest] = (now, 0);
          while (_unforwardedLogged.length > 64) {
            _unforwardedLogged.remove(_unforwardedLogged.keys.first);
          }
        } else {
          _unforwardedLogged[dest] = (seen.$1, seen.$2 + 1);
        }
      }
      return null;
    }

    // Sample the inbound announce rate (drives the passive-mode auto-switch).
    // Counted before the flood-shed below so it reflects true load, not what we
    // chose to process.
    _accountAnnounceLoad();

    // Connected to a busy transport hub, a phone leaf hears the WHOLE network's
    // announce stream — hundreds of new destinations a second. Verifying an
    // Ed25519 signature for each on the UI isolate pegs a core and ANRs the app.
    // So budget the verification of *new* destinations over a small window;
    // re-announces of destinations we already track are cheap (see trustIf) and
    // never throttled, so paths we actually use keep refreshing. A dropped new
    // announce costs nothing — that destination re-announces periodically and
    // outbound traffic reaches the hub regardless.
    final destKey = _hex(p.destHash);
    // Exempt our own overlay's announces from the flood budget — otherwise the
    // rare XPRS announces get shed amid hundreds of foreign ones a second and
    // nodes never learn each other's routes (no media fetch, no FEED backfill).
    if (!_paths.containsKey(destKey) &&
        !_isPriorityAnnounce(p) &&
        // What a client at the other end of a connection says of itself, and
        // what somebody here asked for, is no flood: both have a limit of their
        // own ([_takeNearToken]). A client that came back announces all it has
        // at once, and all but one of it was dropped here (2027-01-01).
        !(p.hops == 0 &&
            p.headerType == RnsHeaderType.header1 &&
            (_ifaceByLabel(viaArg)?.client ?? false)) &&
        !_pathWaiters.containsKey(destKey) &&
        p.context != RnsContext.pathResponse) {
      final nowMs = DateTime.now().millisecondsSinceEpoch;
      if (nowMs - _annWindowStart >= _annBudgetWindowMs) {
        _annWindowStart = nowMs;
        _annCount = 0;
      }
      if (_annCount >= _annBudgetPerWindow) return null; // shed the flood
      _annCount++;
    }

    // Skip re-verifying an unchanged re-announce of a destination we already
    // verified — the common case once the table is warm — but only one that
    // cannot move the path: same key and app_data, the same interface and
    // next hop, no fewer hops. The signature is not checked on this path, so
    // anything that could redirect the destination's traffic (another
    // interface, another relay, a shorter route) is verified in full: a
    // forged copy of a known announce, any signature at all, used to repoint
    // the path (Reticulum verifies every announce).
    final nextHopIn =
        p.headerType == RnsHeaderType.header2 ? p.transportId : null;
    bool trusted(Uint8List dh, Uint8List pk, Uint8List ad) {
      final e = _paths[_hex(dh)];
      if (e == null || !_eq(e.publicKey, pk) || !_eq(e.signedAppData, ad)) {
        return false;
      }
      final sameHop = e.nextHop == null
          ? nextHopIn == null
          : nextHopIn != null && _eq(e.nextHop!, nextHopIn);
      return e.via == viaArg && sameHop && p.hops + 1 >= e.hops;
    }

    // Anything that will need REAL crypto (trust fast-path miss) draws from the
    // global verify budget — known-dest re-announces with churned app_data and
    // priority announces included. Exhausted budget = shed the packet; the
    // destination re-announces periodically, nothing is lost but freshness.
    final needsCrypto = !wouldTrustAnnounce(p, trusted);
    if (needsCrypto &&
        !_takeNearToken(p, viaArg) &&
        !_takeVerifyToken(priority: _isPriorityAnnounce(p))) {
      return null;
    }

    final ann = await validateAnnounce(p, trustIf: trusted);
    if (ann == null) return null;
    remember(); // processed for real — only now may the sibling copy be a dup

    var pathHops = p.hops + 1; // hop just taken to reach us
    // If the announce arrived relayed (HEADER_2), the relayer's id is the next
    // hop toward this destination; a direct (HEADER_1) announce is a neighbour.
    var nextHop =
        p.headerType == RnsHeaderType.header2 ? p.transportId : null;
    var via = viaArg;
    // Identity-level LAN reachability. A node's per-destination announces ride
    // unreliable Wi-Fi BROADCAST, so this specific dest's LAN announce may be
    // lost while ANOTHER of the same node's dests (chat/lxmf) was heard over the
    // LAN — leaving this dest stuck on a slow hub path even though the node is a
    // direct LAN neighbour. If we've heard THIS identity over a fast direct
    // medium, treat this dest as reachable there too: a direct 1-hop path on
    // that interface (the LAN peer table already knows the node's address to
    // unicast to). This is what makes co-located transfer use the LAN reliably
    // instead of depending on every single dest's broadcast landing.
    //
    // The pin is EVIDENCE, not a fact: it says "we heard this peer there", and
    // a peer can leave. Age it against the announces we keep hearing, and when
    // it goes stale, demote the paths it pinned (see [_demoteIdentityPaths] for
    // why removing the pin alone is not enough).
    final idHex = _hex(ann.identity.hash);
    final nowMs = DateTime.now().millisecondsSinceEpoch;
    // Only a peer heard DIRECTLY is a neighbour on that medium. An announce a
    // LAN neighbour relayed from four hops away arrives on the LAN too, and
    // pinning on it made a station behind a public hub look like a host on
    // this network: every later path of it was rewritten to a one-hop LAN
    // path with no next hop, and what was sent on it went nowhere (measured
    // 2026-10-15, desktop to a C3 station through rns.wisco.network).
    final heardDirect = pathHops <= 1;
    final pin = _identityFastVia[idHex];
    if (pin != null) {
      if (viaArg == pin.label && heardDirect) {
        pin.heardMs = nowMs; // still there — refresh liveness
        pin.misses = 0;
      } else if (_speedRank(viaArg) < _speedRank(pin.label)) {
        pin.misses++; // heard only on a slower medium: it may have moved
      }
      if (nowMs - pin.heardMs > _fastViaTtlMs ||
          pin.misses >= _fastViaMaxMisses) {
        _identityFastVia.remove(idHex);
        log?.call('path pin ${idHex.substring(0, 8)} ${pin.label} -> $viaArg '
            '(stale: peer no longer heard on ${pin.label})');
        _demoteIdentityPaths(idHex, pin.label, viaArg, nextHop, pathHops, nowMs);
      }
    }
    final fast = _identityFastVia[idHex];
    if (fast != null &&
        _speedRank(fast.label) > _speedRank(via) &&
        _ifaceByLabel(fast.label) != null) {
      via = fast.label;
      nextHop = null;
      pathHops = 1;
    }
    // Record the fastest data-capable interface we've heard this identity on, so
    // later announces of its OTHER dests can be upgraded to it (above). When it
    // gets FASTER, proactively upgrade EVERY already-known path of this identity
    // to that interface right now — otherwise a sibling dest whose own (rare,
    // broadcast) announce already landed on the hub would stay stuck there until
    // its next announce, and those are minutes apart / often dropped.
    if (heardDirect) _noteClient(ann.identity, idHex, viaArg);
    if (!_isAnnounceOnly(viaArg) && heardDirect) {
      final cur = _identityFastVia[idHex];
      if (cur == null || _speedRank(viaArg) > _speedRank(cur.label)) {
        _identityFastVia[idHex] = _FastVia(viaArg, nowMs);
        for (final e in _paths.values) {
          if (_hex(e.identity.hash) == idHex &&
              _speedRank(viaArg) > _speedRank(e.via)) {
            e.via = viaArg;
            e.nextHop = null;
            e.hops = 1;
            e.updatedMs = nowMs;
            onPathChanged?.call(e);
          }
        }
      }
    }
    final key = _hex(ann.destHash);
    final held = _paths[key];
    // A path through an interface that is gone is none: a client that
    // reconnected comes back on a new connection, and its announce there
    // lost to the dead one (same hops, same medium), so every link request
    // for it went into the closed socket (bench 2026-12-09: the Pi archiver
    // held a desktop "via tcps#1" after it had reconnected as tcps#2).
    final existing =
        held != null && _ifaceByLabel(held.via) == null ? null : held;
    // Path preference. A path's usefulness for DATA depends on whether the
    // interface it was heard on can carry data: the LAN UDP interface is
    // announce-only (it drops all non-announce packets), so a path learned there
    // can never carry a link/DHT/file transfer. Such a path must NOT shadow a
    // data-capable (hub/TCP) path even though the LAN announce is fewer hops —
    // that shadowing made every link to a co-located peer time out. Rules:
    //   1. a data-capable ingest always replaces an announce-only entry (any hops);
    //   2. an announce-only ingest never overwrites a data-capable entry;
    //   3. within the same capability class, prefer fewer/equal hops (LRU refresh).
    final viaAnnounceOnly = _isAnnounceOnly(via);
    final existingAnnounceOnly =
        existing != null && _isAnnounceOnly(existing.via);
    final bool replace;
    if (_own.contains(key)) {
      // Our own destination, its announce come back through a hub: never a
      // path. Learned, it sent every link request for us back out to that
      // hub, and nobody could open a link to this node (bench 2026-12-09: a
      // desktop behind n5 held "f763aec5 via n5, 3 hops" for its own door).
      replace = false;
    } else if (existing == null) {
      replace = true;
    } else if (viaAnnounceOnly && !existingAnnounceOnly) {
      replace = false;
    } else if (!viaAnnounceOnly && existingAnnounceOnly) {
      replace = true;
    } else {
      // Same capability class: prefer the faster medium first (a direct LAN
      // path beats the internet hub AND BLE for a co-located peer), then
      // fewer/equal hops (equal = LRU refresh of the same-quality path).
      // Directness first: a neighbour we hear ourselves (hops 0) outranks a
      // peer reached through someone else, whatever medium each arrived on.
      // Otherwise the faster medium, then fewer/equal hops (equal = LRU
      // refresh of the same-quality path).
      final newRank = _speedRank(via);
      final oldRank = _speedRank(existing.via);
      // "Direct" = the peer itself put this on the wire and we heard it: one
      // hop taken to reach us, nobody in between.
      final newDirect = pathHops <= 1;
      final oldDirect = existing.hops <= 1;
      if (newDirect != oldDirect) {
        replace = newDirect;
      } else if (!newDirect && pathHops != existing.hops) {
        // Neither is direct: the medium named here is only the FIRST hop, and
        // a LAN neighbour relaying into the internet is the hub path with one
        // more hop in front. Measured 2026-10-15: a desktop asked for a path
        // to a station two hops away through rns.wisco.network, a phone on
        // its LAN answered first with its own 22-minute-old route through
        // another hub, and the LAN rank kept that four-hop path over the
        // two-hop one; nothing sent on it arrived. Fewer hops first.
        replace = pathHops < existing.hops;
      } else if (newRank != oldRank) {
        replace = newRank > oldRank;
      } else {
        replace = pathHops <= existing.hops;
      }
    }
    if (replace) {
      if (existing != null && existing.via != via) {
        log?.call('path ${_hex(ann.destHash).substring(0, 8)} '
            '${existing.via} -> $via (rank ${_speedRank(existing.via)}'
            '->${_speedRank(via)}, hops ${existing.hops}->$pathHops)');
      }
      // Re-insert at the tail so recently-heard destinations are youngest —
      // the table is an LRU bounded by [maxPaths] (below) so the network-wide
      // announce flood can't grow it without bound (the old OOM).
      _paths.remove(key);
      _clearAsk(key); // answered — the next genuine need may ask immediately
      _paths[key] = RnsPathEntry(
        destHash: ann.destHash,
        identity: ann.identity,
        publicKey: ann.publicKey,
        appData: ann.appData,
        signedAppData: ann.signedAppData,
        hops: pathHops,
        via: via,
        nextHop: nextHop,
        updatedMs: DateTime.now().millisecondsSinceEpoch,
        // Only a transport node ever replays these, so only it pays the bytes.
        announceData: transportId != null ? p.data : null,
      );
      onPathChanged?.call(_paths[key]!);
      if (_pathWaiters.isNotEmpty) _answerWaiters(key);
      _evictPastCap();
    }

    // Relay the announce onward only as an active transport node. In passive
    // mode we still learned the path above and return the announce for local
    // delivery, but we don't carry the network's flood on our back.
    if (!_passive) _rebroadcast(p, ann, pathHops, via);
    return ann;
  }

  /// Drop the oldest paths past [maxPaths] (insertion order = age), except a
  /// peer heard directly (one hop or none) on an interface that is still up:
  /// that one goes to the young end instead. A hub hears the whole network's
  /// announces, and a client that announces once an hour was the oldest entry
  /// long before its next one: n5 dropped the path to a board on its own
  /// socket, learned it again from a copy eight hops away through another
  /// hub, and every link request to the board went there and was lost
  /// (2026-12-20, X3K9Y4 behind n5). Bounded: at most [maxPaths] steps.
  void _evictPastCap() {
    var steps = _paths.length;
    while (_paths.length > maxPaths && steps-- > 0) {
      final key = _paths.keys.first;
      final e = _paths.remove(key)!;
      if (e.hops <= 1 && _ifaceByLabel(e.via) != null) _paths[key] = e;
    }
    // Every entry left is a live neighbour: the cap gives way, not them.
  }

  /// Transport-node forwarding of non-announce packets. Returns true if the
  /// packet was forwarded (i.e. it was transit traffic, not for this node):
  ///   - destType==LINK with a tracked route -> forward to the other interface
  ///     (proof, link data, resource — both directions);
  ///   - HEADER_2 addressed to us (transport_id==ours) -> forward toward the
  ///     destination's path next hop, and (for a LINKREQUEST) remember the link
  ///     so its reverse + data packets route back.
  /// Gate on the answers above, per destination and asker: a storm must not turn
  /// into an answer storm on a slow bearer. Bounded so it cannot grow.
  final Map<String, int> _pathAnswerAt = {};
  static const int _pathAnswerGapMs = 5000;
  static const int _maxPathAnswerGates = 256;

  /// Replay the stored announce for [wanted] to the asker on [via], tagged with
  /// our transport id (RNS PATH_RESPONSE). No-op for a leaf, for a destination
  /// we do not hold, for one we only know THROUGH the asker's own interface
  /// (it would learn nothing and we would loop), or past the hop limit.
  void _answerPathRequestForOthers(Uint8List wanted, String via) {
    final myId = transportId;
    if (myId == null || _passive) return;
    final e = _paths[_hex(wanted)];
    if (e == null) return;
    // It was a client here and its connection has closed: that is no way to it
    // any more. Asked on instead ([_discoverFor]), and answered when it is
    // back. A phone that was woken for a file came back on a new connection
    // while the links to it were sent down the old one (2026-12-31).
    if (_ifaceByLabel(e.via) == null) {
      _paths.remove(_hex(wanted));
      return;
    }
    final data = e.announceData;
    if (data == null) return;
    if (e.via == via) return;
    // A leaf with the edge bridge lifts ITS RADIO NEIGHBOURS into the
    // transport and nothing else (XPRS.md 12.12.3): it answers for a
    // destination it heard on an edge bearer, never for one it learned from a
    // hub. A phone on four hubs used to replay hub A's paths to hub B's
    // askers, which is a transport node's work, on a battery.
    if (edgeBridge && !edgeQuiet) {
      final src = _ifaceByLabel(e.via);
      if (src == null || !src.edge) return;
    }
    if (e.hops >= kRnsMaxHops) return;
    final out = _ifaceByLabel(via);
    if (out == null) return;
    final nowMs = DateTime.now().millisecondsSinceEpoch;
    // Per asker: one gate for all left the second client that asked for the
    // same station within five seconds without an answer, so without a link
    // (found 2026-12-27 with two logins in a row).
    final key = '${_hex(wanted)}|$via';
    final last = _pathAnswerAt[key];
    if (last != null && nowMs - last < _pathAnswerGapMs) return;
    if (_pathAnswerAt.length >= _maxPathAnswerGates) {
      _pathAnswerAt.remove(_pathAnswerAt.keys.first);
    }
    _pathAnswerAt[key] = nowMs;
    // Our stored hops is the RNS convention (wire + 1) = the distance from us,
    // so we put that on the wire and the asker stores it + 1: itself one hop
    // further away than we are.
    out.send(RnsPacket(
      destHash: e.destHash,
      data: data,
      packetType: RnsPacketType.announce,
      context: RnsContext.pathResponse,
      headerType: RnsHeaderType.header2,
      transportType: RnsTransportType.transport,
      transportId: myId,
      hops: e.hops,
    ).pack());
    // Counted ([pathAnswersServed]), not logged: a busy hub answers many.
    _pathAnswersServed++;
  }

  int _pathAnswersServed = 0;

  /// This node's own destinations, as it announces them ([sendAnnounce]).
  final Set<String> _own = <String>{};

  /// The last announce of each, to answer who asks for it ([_answerOwn]).
  final Map<String, Uint8List> _ownAnnounce = {};

  /// [wanted] is ours and [via] asked for it: our announce goes back there,
  /// and only there, as a path response, as Reticulum does. The host used to
  /// announce everything to everybody instead, at most every 30 s and to a hub
  /// hardly ever ([sendAnnounce]): 23 requests in 15 minutes, none answered,
  /// and after a restart of its hub a node could not be found until its next
  /// announce (measured 2026-12-23). False when nothing was announced yet.
  bool _answerOwn(Uint8List wanted, String via) {
    final key = _hex(wanted);
    final raw = _ownAnnounce[key];
    final out = _ifaceByLabel(via);
    if (raw == null || out == null) return false;
    final nowMs = DateTime.now().millisecondsSinceEpoch;
    final gate = '$key|$via';
    if (nowMs - (_pathAskedAt[gate] ?? 0) <= 2000) return true;
    if (_pathAskedAt.length >= 512) {
      _pathAskedAt.removeWhere((_, at) => nowMs - at > 2000);
    }
    _pathAskedAt[gate] = nowMs;
    final p = RnsPacket.parse(raw);
    if (p == null) return false;
    out.send(RnsPacket(
      destHash: p.destHash,
      data: p.data,
      packetType: RnsPacketType.announce,
      context: RnsContext.pathResponse,
      headerType: RnsHeaderType.header1,
      transportType: RnsTransportType.broadcast,
      destType: p.destType,
      hops: 0,
    ).pack());
    _ownAnswers++;
    return true;
  }

  /// Requests for our own destinations answered since start.
  int get ownPathAnswers => _ownAnswers;
  int _ownAnswers = 0;

  /// Path discovery: when each destination was last asked on for others.
  final Map<String, int> _discoveredAt = {};

  /// Who asked for a destination this node did not know, by destination,
  /// then interface label, with when: answered as the path arrives.
  final Map<String, Map<String, int>> _pathWaiters = {};

  /// How long an asker waits for a path asked on its behalf, and the
  /// least gap between two asks on for one destination.
  static const int _discoverWaitMs = 30000;
  static const int _discoverGapMs = 20000;
  static const int _maxDiscoveries = 4096;

  /// How many path requests this node asked on for others.
  int get pathDiscoveries => _pathDiscoveries;
  int _pathDiscoveries = 0;

  /// Connections something came in on that was passed on for others.
  final Set<String> _relays = {};

  /// The questions asked on or heard already, by destination and mark: the mark
  /// stays the asker's all the way, so a question that comes round again is
  /// known.
  final Set<String> _askTags = {};

  /// Questions not asked on, for status.
  int get pathAsksSpared => _asksSpared;
  int _asksSpared = 0;

  /// WHO IS ASKED. Every question used to go to every interface with a new
  /// mark, and 512 destinations were remembered for the pause: past that three
  /// nodes of one home asked each other the questions of the public hubs in
  /// circles, 9,000 packets a minute, and a hub sent each one to all its phones
  /// (measured 2026-12-31). Now:
  ///   - what a shared hub asks is asked on only to clients that pass on for
  ///     others: the hubs ask each other, and the LAN hears its own announces;
  ///   - a client that passes on nothing is not asked: what it has, it announced.
  ///
  /// [wanted] was asked for on [via] and this node knows no path to it: ask
  /// on every other interface that carries data (never back where it came
  /// from, never onto an edge radio or a quiet client), at most once per [_discoverGapMs] per
  /// destination, and keep the asker to answer when the path arrives
  /// ([_answerWaiters]). A transport node only, as a leaf does no
  /// transport work for others.
  void _discoverFor(Uint8List wanted, String via, [Uint8List? mark]) {
    final myId = transportId;
    if (myId == null || _passive) return;
    if (edgeBridge && !edgeQuiet) return;
    final key = _hex(wanted);
    if (_paths.containsKey(key) || _own.contains(key)) return;
    final nowMs = DateTime.now().millisecondsSinceEpoch;
    final waiters = _pathWaiters.putIfAbsent(key, () => <String, int>{});
    waiters[via] = nowMs;
    while (_pathWaiters.length > _maxDiscoveries) {
      _pathWaiters.remove(_pathWaiters.keys.first);
    }
    if (mark != null) {
      if (!_askTags.add('$key|${_hex(mark)}')) {
        _asksSpared++;
        return;
      }
      while (_askTags.length > _maxDiscoveries) {
        _askTags.remove(_askTags.first);
      }
    }
    final last = _discoveredAt[key];
    if (last != null && nowMs - last < _discoverGapMs) return;
    _discoveredAt.remove(key);
    _discoveredAt[key] = nowMs;
    while (_discoveredAt.length > _maxDiscoveries) {
      _discoveredAt.remove(_discoveredAt.keys.first);
    }
    var sent = 0;
    final fromHub = _ifaceByLabel(via)?.uplink ?? false;
    final its = _clientMay[key];
    for (final iface in _interfaces) {
      // A client is asked when it passes on for others, or when the
      // destination is its own: known from its identity, though its announce
      // of this one never came (a lost packet, a restart). Without the second
      // it could not be found until its next announce (2027-01-01).
      final relay = iface.client && (_relays.contains(iface.label) || its == iface.label);
      if ((iface.client || fromHub) && !relay) {
        _asksSpared++;
        continue;
      }
      // A quiet client (a browser through a gateway) gets only what it
      // asked for: a request of somebody else's is not that.
      if (iface.label == via || iface.edge || iface.announceOnly || iface.quiet) {
        continue;
      }
      final tag = mark ?? Uint8List(16);
      if (mark == null) {
        for (var i = 0; i < 16; i++) {
          tag[i] = _rng.nextInt(256);
        }
      }
      final data = BytesBuilder()
        ..add(wanted)
        ..add(myId)
        ..add(tag);
      iface.send(RnsPacket(
        destHash: _pathRequestDest,
        data: data.toBytes(),
        headerType: RnsHeaderType.header1,
        transportType: RnsTransportType.broadcast,
        destType: RnsDestType.plain,
        packetType: RnsPacketType.data,
        context: RnsContext.none,
        hops: 0,
      ).pack());
      sent++;
    }
    if (sent > 0) _pathDiscoveries++;
  }

  // ── What a client of ours may be asked for ──────────────────────────────

  /// The names of this node's own destinations (the ten bytes an announce
  /// carries): XPRS installs all have the same ones.
  final Map<String, Uint8List> _ownNames = {};
  void _noteName(Uint8List raw) {
    final p = RnsPacket.parse(raw);
    if (p == null || p.data.length < 74) return;
    final n = Uint8List.fromList(Uint8List.sublistView(p.data, 64, 74));
    if (_ownNames.length < 32) _ownNames[_hex(n)] = n;
  }

  /// Destinations of the clients here, worked out from their identity, and the
  /// connection each is on. Bounded; the oldest goes.
  final Map<String, String> _clientMay = {};
  final Map<String, String> _clientNoted = {};
  static const int _maxClientMay = 16384;
  void _noteClient(RnsIdentity who, String idHex, String via) {
    if (transportId == null || _clientNoted[idHex] == via) return;
    if (!(_ifaceByLabel(via)?.client ?? false)) return;
    _clientNoted.remove(idHex);
    _clientNoted[idHex] = via;
    if (_clientNoted.length > 2048) _clientNoted.remove(_clientNoted.keys.first);
    for (final n in _ownNames.values) {
      final k = _hex(RnsCrypto.truncatedHash(Uint8List.fromList([...n, ...who.hash])));
      _clientMay.remove(k);
      _clientMay[k] = via;
    }
    while (_clientMay.length > _maxClientMay) {
      _clientMay.remove(_clientMay.keys.first);
    }
  }

  // ── The proof of a single packet finds its way back ─────────────────────

  /// Single packets passed on, and single packets that were ours: the address
  /// their proof comes to (the first 16 bytes of the packet's hash) and the
  /// interface they came from, as Reticulum's reverse table. A proof names
  /// nothing else, so it went to every interface of the node that made it and
  /// ended at the first station in between: the sender, never told, sent the
  /// same message five times more (2027-01-01). Bounded; the oldest goes.
  final Map<String, String> _proofBack = {}, _proofOfOwn = {};
  static const int _maxProofs = 8192;
  static void _noteProof(Map<String, String> to, RnsPacket p, String via) {
    to[_hex(Uint8List.sublistView(p.packetHash(), 0, 16))] = via;
    while (to.length > _maxProofs) {
      to.remove(to.keys.first);
    }
  }

  /// Proofs sent back the way their packet came, for status.
  int get proofsReturned => _proofsReturned;
  int _proofsReturned = 0;

  /// A path to [key] was learned: every asker still waiting for it gets the
  /// answer it asked for ([_discoverFor]).
  void _answerWaiters(String key) {
    final waiters = _pathWaiters.remove(key);
    if (waiters == null) return;
    final e = _paths[key];
    if (e == null) return;
    final nowMs = DateTime.now().millisecondsSinceEpoch;
    for (final w in waiters.entries) {
      if (nowMs - w.value > _discoverWaitMs) continue;
      _pathAnswerAt.remove('$key|${w.key}'); // each asker gets its answer
      _answerPathRequestForOthers(e.destHash, w.key);
    }
  }

  /// How many path requests we answered for OTHER stations — the number that
  /// says whether being a transport node is doing anybody any good.
  int get pathAnswersServed => _pathAnswersServed;

  bool _maybeForward(RnsPacket p, String via) {
    final myId = transportId;
    if (myId == null) return false;
    if (p.hops >= kRnsMaxHops) return false;

    // 1) A packet addressed to a link we bridge.
    if (p.destType == RnsDestType.link) {
      final route = _linkTable[_hex(p.destHash)];
      if (route == null) return false;
      final out = route.other(via);
      if (out == null) return false;
      route.touch();
      out.send(_reframeLink(p).pack());
      return true;
    }

    if (p.packetType == RnsPacketType.proof && p.destType == RnsDestType.single) {
      final back = _proofBack.remove(_hex(p.destHash));
      final out = back == null || back == via ? null : _ifaceByLabel(back);
      if (out == null) return false;
      _proofsReturned++;
      out.send(RnsPacket(
        destHash: p.destHash,
        data: p.data,
        headerType: RnsHeaderType.header1,
        transportType: RnsTransportType.broadcast,
        destType: RnsDestType.single,
        packetType: RnsPacketType.proof,
        context: p.context,
        contextFlag: p.contextFlag,
        hops: p.hops + 1,
      ).pack());
      return true;
    }

    // 2) A transport-addressed packet whose next hop is us.
    if (p.headerType == RnsHeaderType.header2 &&
        p.transportId != null &&
        _eq(p.transportId!, myId) &&
        p.transportType == RnsTransportType.transport) {
      // Addressed to one of ours: it is delivered here, never sent on.
      if (_own.contains(_hex(p.destHash))) return false;
      final path = _paths[_hex(p.destHash)];
      if (path == null) return false; // no route to the destination
      final outIface = _ifaceByLabel(path.via);
      if (outIface == null) return false;

      if (p.packetType == RnsPacketType.linkRequest) {
        final inIface = _ifaceByLabel(via);
        if (inIface != null) {
          _pruneLinkRoutes();
          _linkTable[_hex(RnsLink.linkIdFromRequest(p))] =
              _LinkRoute(inIface, outIface);
        }
      }
      if (p.packetType == RnsPacketType.data && p.destType == RnsDestType.single) {
        _noteProof(_proofBack, p, via);
      }
      outIface.send(_forwardToward(p, path).pack());
      return true;
    }
    return false;
  }

  // Forward a dest-addressed packet one hop toward [path]. If the destination is
  // a direct neighbour of the next node (path.nextHop == null) send HEADER_1
  // (consume the transport id); otherwise keep transport-addressing to the next
  // transport. hops is incremented.
  RnsPacket _forwardToward(RnsPacket p, RnsPathEntry path) {
    final toTransport = path.nextHop != null;
    return RnsPacket(
      destHash: p.destHash,
      data: p.data,
      headerType:
          toTransport ? RnsHeaderType.header2 : RnsHeaderType.header1,
      transportType: toTransport
          ? RnsTransportType.transport
          : RnsTransportType.broadcast,
      destType: p.destType,
      packetType: p.packetType,
      context: p.context,
      contextFlag: p.contextFlag,
      transportId: toTransport ? path.nextHop : null,
      hops: p.hops + 1,
    );
  }

  // Forward a link-addressed packet to the opposite side of the bridge. The next
  // node is a direct neighbour here (leaf-hub-leaf), so HEADER_1 by link_id; the
  // endpoint matches on the link_id regardless of header form.
  RnsPacket _reframeLink(RnsPacket p) => RnsPacket(
        destHash: p.destHash, // = link_id
        data: p.data,
        headerType: RnsHeaderType.header1,
        transportType: RnsTransportType.broadcast,
        destType: RnsDestType.link,
        packetType: p.packetType,
        context: p.context,
        contextFlag: p.contextFlag,
        hops: p.hops + 1,
      );

  RnsInterface? _ifaceByLabel(String label) {
    for (final i in _interfaces) {
      if (i.label == label) return i;
    }
    return null;
  }

  /// Room for one more link: those silent for [_linkRouteTtlMs] go, and when
  /// the table is still full, the eighth of it that has been silent longest.
  /// Never by age: the oldest link of a busy hub is a transfer still running,
  /// and dropping it stopped every large download after half a minute
  /// (hub1, 2026-12-27).
  void _pruneLinkRoutes() {
    final now = DateTime.now().millisecondsSinceEpoch;
    if (_linkTable.length < maxLinkRoutes && now - _linkPrunedMs < 60000) {
      return;
    }
    _linkPrunedMs = now;
    _linkTable.removeWhere((_, r) => now - r.lastMs > _linkRouteTtlMs);
    if (_linkTable.length < maxLinkRoutes) return;
    final byIdle = _linkTable.entries.toList()
      ..sort((a, b) => a.value.lastMs.compareTo(b.value.lastMs));
    final drop = max(_linkTable.length - maxLinkRoutes + 1, maxLinkRoutes >> 3);
    for (final e in byIdle.take(drop)) {
      _linkTable.remove(e.key);
    }
    linkRoutesDropped += drop;
  }

  int _linkPrunedMs = 0;

  /// Links bridged now, and how many were dropped for room: a hub that keeps
  /// dropping is too small for its traffic.
  int get linkRoutes => _linkTable.length;
  int linkRoutesDropped = 0;

  static bool _eq(Uint8List a, Uint8List b) {
    if (a.length != b.length) return false;
    for (var i = 0; i < a.length; i++) {
      if (a[i] != b[i]) return false;
    }
    return true;
  }

  // Rebroadcast an announce onto every interface except the one it arrived on.
  void _rebroadcast(RnsPacket p, RnsAnnounce ann, int pathHops, String via) {
    final tid = transportId;
    if (tid == null) return;
    if (pathHops >= kRnsMaxHops) return;
    var others = _interfaces.where((i) => i.label != via && !i.quiet);
    // An announce that arrived from a shared transport is not carried to
    // another shared transport: they hold the same flood, so the copies are
    // pure upload, and a hub's announce budget charges us for them. Local
    // peers (LAN, BLE, our own hub) still go up to every uplink.
    final viaIfaceForUplink = _ifaceByLabel(via);
    if (viaIfaceForUplink?.uplink ?? false) {
      others = others.where((i) => !i.uplink);
    }
    // Nor is an announce heard on the LAN. A neighbour there shares this
    // network's internet and dials the hubs itself, and a hub takes the
    // NEWER of two copies even when it is longer: the neighbour's LAN
    // announces, every half minute, lifted by us, kept replacing its own
    // direct route at the hub with one through us, and what the hub sent it
    // that way was lost (measured 2026-10-15, desktop and phone on one LAN,
    // a C3 station answering through rns.wisco.network). Bluetooth peers and
    // the clients of our own hub have no other way up and are still lifted.
    if (via == 'lan') {
      others = others.where((i) => !i.uplink);
    }
    if (edgeQuiet) {
      // Carry everything onward, but never onto a bearer that cannot afford
      // the flood.
      others = others.where((i) => !i.edge);
    } else if (edgeBridge) {
      // Only carry announces heard on an edge (e.g. BLE local peers) and only
      // onto core interfaces — never re-air the internet flood onto BLE, and
      // never loop a hub announce across other hub uplinks.
      final viaIface = _ifaceByLabel(via);
      if (viaIface == null || !viaIface.edge) return;
      others = others.where((i) => !i.edge);
    }
    final targets = others.toList();
    if (targets.isEmpty) return;

    final relay = RnsPacket(
      destHash: ann.destHash,
      data: p.data,
      headerType: RnsHeaderType.header2,
      transportType: RnsTransportType.transport,
      destType: RnsDestType.single,
      packetType: RnsPacketType.announce,
      context: p.context,
      contextFlag: p.contextFlag,
      transportId: tid,
      hops: pathHops,
    );
    final raw = relay.pack();
    final d = _hex(ann.destHash);
    final nowMs = DateTime.now().millisecondsSinceEpoch;
    for (final iface in targets) {
      // A hub rations announces per DESTINATION, whoever sends them: a relay
      // that repeats a destination faster than the hub's target mutes it for
      // its owner too. Same budget as our own ([sendAnnounce]).
      if (iface.uplink) {
        final k = '${identityHashCode(iface)}|$d';
        final last = _uplinkAnnouncedMs[k];
        if (last != null && nowMs - last < uplinkAnnounceGap.inMilliseconds) {
          _uplinkAnnouncesHeld++;
          continue;
        }
        _uplinkAnnouncedMs.remove(k);
        if (_uplinkAnnouncedMs.length >= 4096) {
          _uplinkAnnouncedMs.remove(_uplinkAnnouncedMs.keys.first);
        }
        _uplinkAnnouncedMs[k] = nowMs;
      }
      iface.send(raw);
      _announcesRebroadcast++;
    }
  }

  static String _hex(List<int> b) =>
      b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();
}

/// A bridged link: the two interfaces a transit link's packets route between.
class _LinkRoute {
  final RnsInterface a;
  final RnsInterface b;
  int lastMs;
  _LinkRoute(this.a, this.b) : lastMs = DateTime.now().millisecondsSinceEpoch;

  /// The interface opposite to the one a packet arrived on ([viaLabel]).
  RnsInterface? other(String viaLabel) {
    if (viaLabel == a.label) return b;
    if (viaLabel == b.label) return a;
    return null;
  }

  void touch() => lastMs = DateTime.now().millisecondsSinceEpoch;
}

/// When we may next ask for a path to one destination, and how long we waited
/// last time (doubling while nobody answers).
class _AskState {
  const _AskState({required this.nextMs, required this.waitMs});
  final int nextMs;
  final int waitMs;
}
