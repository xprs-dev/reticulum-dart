/*
 * RNS LAN interface — broadcast DISCOVERY, UNICAST data.
 *
 * Same-network nodes find each other without a hub, then exchange DATA (links,
 * resources, DHT, LXMF) directly at LAN speed instead of routing through an
 * internet hub just because they also see it.
 *
 * Wi-Fi drops/rate-limits BROADCAST (power-save, airtime protection), often
 * asymmetrically per device — proven live: one phone's subnet broadcasts
 * reached the other but never vice-versa, while direct UNICAST worked flawlessly
 * both ways. So this interface uses the medium the way every real LAN app does:
 *   - OUR OWN announces and path requests broadcast (limited 255.255.255.255 +
 *     each subnet-directed x.y.z.255) — cheap periodic discovery beacons — and
 *     are also unicast to every known peer, since Wi-Fi delivers unicast where
 *     it drops broadcast.
 *   - A RELAYED announce (one a transport node re-airs for somebody else,
 *     HEADER_2) is unicast to known peers only, and dropped when there are
 *     none. It discovers nothing: it is addressed at peers who are already
 *     here. Broadcasting it was the LAN storm — on a phone promoted to a
 *     transport node, every announce from four public hubs went out on the
 *     subnet and came straight back, nineteen thousand times in forty
 *     minutes, each copy parsed twice and shipped across an isolate before
 *     being thrown away.
 *   - DATA is UNICAST to each known peer's address. Peers are learned from the
 *     SOURCE of ANY datagram — a broadcast announce OR an inbound unicast — so
 *     the lane BOOTSTRAPS even from one-way broadcast: A hears B's announce and
 *     unicasts to B; B learns A's address from that unicast's source and
 *     unicasts back. Only ONE broadcast direction needs to work for full
 *     bidirectional unicast.
 * With no known peer yet, data has nowhere to go and is dropped (the peer will
 * be learned from the next announce, then link retries succeed) — never
 * broadcast, so a busy node can't blast transit traffic across the subnet.
 * One raw RNS packet per UDP datagram.
 *
 * Our own frames never come back in. A broadcast returns to its sender, from
 * an address we know or, after a Wi-Fi change, a hotspot, a P2P group, an
 * access point that reflects, one we do not; so the filter is not the source
 * address alone but a ring of the frames we just sent. The decisions live in
 * pure functions ([planTx], [isRelayedAnnounce], [LanSentRing]) so they are
 * tested without a socket.
 */
import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'rns_packet.dart';
import 'rns_transport.dart';

/// What [RnsLanInterface.send] does with one frame.
enum LanTx {
  /// Discovery: every broadcast address AND every known peer.
  broadcastAndUnicast,

  /// Known peers only: the one it is for when we know which that is
  /// ([LanOwners]), else each of them.
  unicastOnly,

  /// Only the neighbours that forward for others: a stranger's announce, or
  /// a question asked on somebody's behalf. A phone in a pocket can do
  /// nothing with either, and was sent thousands a minute by a busy hub on
  /// its LAN, which kept it awake (measured 2026-12-25).
  relaysOnly,

  /// Nobody to send it to.
  drop,
}

/// A bounded memory of the frames we sent, so the copy the network hands
/// back is recognised whatever address it comes from. FNV-1a over the bytes:
/// two frames we sent that collide in 64 bits within the ring's lifetime is
/// not a case worth a byte of state.
///
/// The 64 bits are kept as two 32-bit lanes rather than one 64-bit integer,
/// because this library compiles for the web too, where an `int` IS a double:
/// `0xcbf29ce484222325` cannot be represented there and dart2js refused the
/// file outright — the whole web build had been failing on these two literals.
/// Two lanes also keep one arithmetic for both platforms: everything below is
/// masked to 32 bits, so the VM and the browser agree digest for digest.
class LanSentRing {
  LanSentRing({this.size = 128})
      : _hi = List<int>.filled(size, 0),
        _lo = List<int>.filled(size, 0);
  final int size;
  final List<int> _hi;
  final List<int> _lo;
  int _next = 0;
  int _count = 0;

  /// FNV-1a offset bases. Two different ones give two lanes that do not move
  /// together, which is what makes the pair worth 64 bits.
  static const int _basisHi = 0x811c9dc5;
  static const int _basisLo = 0x1000193;

  /// One 32-bit FNV-1a lane.
  ///
  /// The multiply by the prime is written as the prime's own bits
  /// (2^24 + 2^8 + 2^7 + 2^4 + 2^1 + 1) with every partial masked, because
  /// `h * 0x01000193` overflows a double's 53 bits of exactness on the web
  /// and would silently give a different digest there.
  static int lane(Uint8List raw, int basis) {
    var h = basis;
    for (final b in raw) {
      h = (h ^ b) & 0xFFFFFFFF;
      var acc = h;
      acc = (acc + ((h << 1) & 0xFFFFFFFF)) & 0xFFFFFFFF;
      acc = (acc + ((h << 4) & 0xFFFFFFFF)) & 0xFFFFFFFF;
      acc = (acc + ((h << 7) & 0xFFFFFFFF)) & 0xFFFFFFFF;
      acc = (acc + ((h << 8) & 0xFFFFFFFF)) & 0xFFFFFFFF;
      acc = (acc + ((h << 24) & 0xFFFFFFFF)) & 0xFFFFFFFF;
      h = acc;
    }
    return h;
  }

  /// The 64-bit digest as its two halves.
  static (int, int) digest(Uint8List raw) =>
      (lane(raw, _basisHi), lane(raw, _basisLo));

  void remember(Uint8List raw) {
    final (hi, lo) = digest(raw);
    _hi[_next] = hi;
    _lo[_next] = lo;
    _next = (_next + 1) % size;
    if (_count < size) _count++;
  }

  bool contains(Uint8List raw) {
    final (hi, lo) = digest(raw);
    for (var i = 0; i < _count; i++) {
      if (_hi[i] == hi && _lo[i] == lo) return true;
    }
    return false;
  }
}

/// Which neighbour an address was heard from: a destination that announced, a
/// transport node that relayed, a link. Bounded, newest kept. A frame for an
/// address in here goes to that neighbour alone; for any other, to all.
class LanOwners {
  LanOwners({this.max = 2048});
  final int max;
  final Map<String, String> _of = {};

  static String _hex(Uint8List raw, int at) {
    final b = StringBuffer();
    for (var i = at; i < at + 16; i++) {
      b.write(raw[i].toRadixString(16).padLeft(2, '0'));
    }
    return b.toString();
  }

  void _put(String key, String ip) {
    _of.remove(key);
    _of[key] = ip;
    if (_of.length > max) _of.remove(_of.keys.first);
  }

  static bool _header2(Uint8List raw) =>
      ((raw[0] >> 6) & 0x03) == RnsHeaderType.header2;

  /// What [raw], heard from [ip], says about who is where.
  void heard(Uint8List raw, String ip) {
    if (raw.length < 19) return;
    final h2 = _header2(raw);
    if ((raw[0] & 0x03) == RnsPacketType.announce) {
      // The relay (its id), or the destination itself.
      _put(_hex(raw, 2), ip);
      if (h2 && raw.length >= 35) _put(_hex(raw, 18), ip);
      return;
    }
    if (((raw[0] >> 2) & 0x03) == RnsDestType.link && !h2) {
      _put(_hex(raw, 2), ip);
    }
  }

  /// The neighbour [raw] is for, or null when that is not known. The first
  /// address is the next hop in a transported frame, else the destination.
  String? ownerOf(Uint8List raw) => raw.length < 19 ? null : _of[_hex(raw, 2)];
}

class RnsLanInterface implements RnsInterface {
  @override
  bool get quiet => false;
  @override
  bool get client => false;
  @override
  final String label;

  @override
  bool get announceOnly => false;
  @override
  bool get edge => false;
  // LAN Ethernet/Wi-Fi: same HW MTU the reference RNS uses for UDP (1064) so
  // links negotiated over the LAN carry ~2x the protocol SDU.
  @override
  int get hardwareMtu => 1064;
  // Fastest medium we have — beats hub TCP and BLE for co-located peers.
  @override
  int get speedRank => 3;
  @override
  bool get uplink => false;

  final int port; // shared listen + send port (all XPRS nodes use the same)
  final String broadcastHost;
  final void Function(Uint8List packetRaw) onPacket;
  final void Function(String msg)? log;

  RawDatagramSocket? _socket;
  late final InternetAddress _broadcastAddr;

  /// Our own IPv4 addresses, so our broadcast loopback (which we also receive)
  /// is never re-processed or learned as a peer. Re-learned periodically: the
  /// list at bind time is the list before Wi-Fi settled.
  final Set<String> _selfAddrs = {};
  int _selfLearnedMs = 0;
  static const int _selfRelearnMs = 60 * 1000;

  /// Subnet-directed broadcast addresses (x.y.z.255 for each local /24), sent
  /// in addition to the limited 255.255.255.255 — Wi-Fi setups differ in which
  /// they forward, so announces go to both to maximise discovery.
  final List<InternetAddress> _directedBcast = [];

  /// Peers learned from inbound datagram sources: ip -> (addr, port, lastMs).
  /// Data is unicast to these. Bounded; stale entries age out.
  final Map<String, _LanPeer> _peers = {};
  static const int _peerTtlMs = 10 * 60 * 1000;
  static const int _maxPeers = 32;

  final LanSentRing _sent = LanSentRing();

  /// Frames we sent that the network handed back, and were dropped unread.
  int get selfDropped => _selfDropped;
  int _selfDropped = 0;

  /// Relayed announces and data with nobody on the LAN to give them to.
  int get nobodyDropped => _nobodyDropped;
  int _nobodyDropped = 0;

  int get peerCount => _peers.length;

  RnsLanInterface({
    required this.port,
    required this.onPacket,
    this.broadcastHost = '255.255.255.255',
    this.log,
    String? label,
  }) : label = label ?? 'lan';

  // Cheap tests straight off the flags byte — no full parse.
  // flags = (header_type<<6)|(context_flag<<5)|(transport_type<<4)|
  //         (dest_type<<2)|packet_type
  static bool _isAnnounce(Uint8List raw) =>
      raw.isNotEmpty && (raw[0] & 0x03) == RnsPacketType.announce;

  /// An announce a transport node re-aired for somebody else: HEADER_2 carries
  /// the relayer's id. Our own announce, and a neighbour's own, are HEADER_1.
  static bool isRelayedAnnounce(Uint8List raw) =>
      _isAnnounce(raw) && ((raw[0] >> 6) & 0x03) == RnsHeaderType.header2;

  /// The send policy, as a pure function of the frame and how many peers we
  /// know. Discovery (our own announce, a path request) must work with nobody
  /// known yet; everything else has a recipient or has none.
  ///
  /// [ofOverlay]: is this announce one of our own overlay's? Those are few and
  /// are how a neighbour without a hub learns who exists, so they reach
  /// everybody; the rest of the public network's go to relays.
  static LanTx planTx(Uint8List raw,
      {required int peers, bool Function(Uint8List raw)? ofOverlay}) {
    if (isRelayedAnnounce(raw)) {
      if (peers == 0) return LanTx.drop;
      // The answer to a neighbour's question goes to them all: which of them
      // asked is not known here.
      final answer = raw.length > 34 && _isPathResponse(raw);
      return answer || ofOverlay == null || ofOverlay(raw)
          ? LanTx.unicastOnly
          : LanTx.relaysOnly;
    }
    if (isAskForAnother(raw)) {
      return peers > 0 ? LanTx.relaysOnly : LanTx.drop;
    }
    if (_isAnnounce(raw) || RnsTransport.isPathRequest(raw)) {
      return LanTx.broadcastAndUnicast;
    }
    return peers > 0 ? LanTx.unicastOnly : LanTx.drop;
  }

  /// The context byte of a HEADER_2 frame: flags, hops, two addresses.
  static bool _isPathResponse(Uint8List raw) =>
      raw[34] == RnsContext.pathResponse;

  /// A path request a transport node makes for somebody else: on the LAN it
  /// carries the node's transport id, where a node asking for itself writes
  /// zeros ([RnsTransport]).
  static bool isAskForAnother(Uint8List raw) {
    // HEADER_1: flags, hops, destination(16), context, then dest(16) + id(16).
    if (!RnsTransport.isPathRequest(raw) || raw.length < 19 + 32) return false;
    for (var i = 19 + 16; i < 19 + 32; i++) {
      if (raw[i] != 0) return true;
    }
    return false;
  }

  /// The name hashes (hex) of our own overlay's announces: where the relayed
  /// announce's data starts, its public key (64), then the name hash (10).
  Set<String> overlayNames = const {};
  bool _ofOverlay(Uint8List raw) {
    const at = 35 + 64;
    if (overlayNames.isEmpty) return true; // not told which: all of them
    if (raw.length < at + 10) return false;
    final b = StringBuffer();
    for (var i = at; i < at + 10; i++) {
      b.write(raw[i].toRadixString(16).padLeft(2, '0'));
    }
    return overlayNames.contains(b.toString());
  }

  final LanOwners _owners = LanOwners();

  /// Frames not sent to a neighbour because they were not for it.
  int get spared => _spared;
  int _spared = 0;

  Future<void> bind() async {
    _broadcastAddr = InternetAddress(broadcastHost);
    final s = await RawDatagramSocket.bind(InternetAddress.anyIPv4, port);
    s.broadcastEnabled = true;
    _socket = s;
    await _learnSelfAddresses();
    log?.call('LAN on UDP $port (broadcast discovery + unicast data)');
    s.listen((event) {
      if (event != RawSocketEvent.read) return;
      final dg = s.receive();
      if (dg == null) return;
      final src = dg.address.address;
      final data = Uint8List.fromList(dg.data);
      if (_selfAddrs.contains(src) || _sent.contains(data)) {
        // Ours, coming back. Nothing here teaches us anything: our own
        // announce, our own rebroadcast of somebody else's. Dropping it
        // before onPacket is what saves the parse, the isolate hop and, for
        // a rebroadcast, learning a path to a peer through ourselves.
        _selfDropped++;
        return;
      }
      // Learn the peer off ANY datagram (announce OR unicast) so the data
      // lane bootstraps bidirectional unicast from one-way broadcast.
      _learnPeer(src, dg.address, dg.port, relays: isRelayedAnnounce(data));
      _owners.heard(data, src);
      try {
        onPacket(data);
      } catch (e) {
        log?.call('onPacket error: $e');
      }
    });
  }

  Future<void> _learnSelfAddresses() async {
    _selfLearnedMs = _nowMs();
    try {
      final found = <String>{};
      final directed = <InternetAddress>[];
      for (final ni in await NetworkInterface.list(
          type: InternetAddressType.IPv4)) {
        for (final a in ni.addresses) {
          if (a.isLoopback) continue;
          found.add(a.address);
          final parts = a.address.split('.'); // assume /24 (home-LAN norm)
          if (parts.length == 4) {
            final d = '${parts[0]}.${parts[1]}.${parts[2]}.255';
            if (!directed.any((x) => x.address == d)) {
              directed.add(InternetAddress(d));
            }
          }
        }
      }
      // Addresses only accumulate: one we had a minute ago may still be the
      // source of a frame in flight, and a stale extra entry costs nothing.
      _selfAddrs.addAll(found);
      for (final d in directed) {
        if (!_directedBcast.any((x) => x.address == d.address)) {
          _directedBcast.add(d);
        }
      }
    } catch (_) {}
  }

  void _learnPeer(String ip, InternetAddress addr, int fromPort,
      {bool relays = false}) {
    final was = _peers[ip];
    final known = was != null;
    final now = _nowMs();
    _peers[ip] = _LanPeer(addr, fromPort == 0 ? port : fromPort, now,
        relays ? now : was?.relayedMs ?? 0);
    if (!known) log?.call('LAN peer $ip (${_peers.length} known)');
    if (_peers.length > _maxPeers) {
      String? oldest;
      var oldestMs = 1 << 62;
      for (final e in _peers.entries) {
        if (e.value.lastMs < oldestMs) {
          oldestMs = e.value.lastMs;
          oldest = e.key;
        }
      }
      if (oldest != null) _peers.remove(oldest);
    }
  }

  int _nowMs() => DateTime.now().millisecondsSinceEpoch;

  @override
  void send(Uint8List packetRaw) {
    final s = _socket;
    if (s == null) return;
    final now = _nowMs();
    _peers.removeWhere((_, p) => p.lastMs < now - _peerTtlMs);
    if (now - _selfLearnedMs > _selfRelearnMs) {
      unawaited(_learnSelfAddresses());
    }
    switch (planTx(packetRaw, peers: _peers.length, ofOverlay: _ofOverlay)) {
      case LanTx.drop:
        _nobodyDropped++;
        return;
      case LanTx.broadcastAndUnicast:
        // Discovery: broadcast (limited + every subnet-directed address) AND
        // unicast to every known peer. Wi-Fi drops broadcast heavily, so
        // relying on it alone left the LAN PATH intermittent. Once ANY datagram
        // from a peer has been seen, every subsequent announce reaches it by
        // reliable unicast, so the LAN path stays up. The broadcast keeps
        // first-contact working; the unicast keeps it STABLE.
        _sent.remember(packetRaw);
        s.send(packetRaw, _broadcastAddr, port);
        for (final d in _directedBcast) {
          s.send(packetRaw, d, port);
        }
        for (final p in _peers.values) {
          s.send(packetRaw, p.addr, p.port);
        }
      case LanTx.unicastOnly:
        // Wi-Fi delivers unicast reliably where it drops broadcast; and a
        // relayed announce or a data packet has a recipient, not an audience.
        _sent.remember(packetRaw);
        final one = isRelayedAnnounce(packetRaw)
            ? null
            : _peers[_owners.ownerOf(packetRaw)];
        if (one != null) {
          _spared += _peers.length - 1;
          s.send(packetRaw, one.addr, one.port);
          return;
        }
        for (final p in _peers.values) {
          s.send(packetRaw, p.addr, p.port);
        }
      case LanTx.relaysOnly:
        _sent.remember(packetRaw);
        for (final p in _peers.values) {
          if (now - p.relayedMs > _peerTtlMs) {
            _spared++;
            continue;
          }
          s.send(packetRaw, p.addr, p.port);
        }
    }
  }

  Future<void> close() async {
    _socket?.close();
    _socket = null;
  }
}

class _LanPeer {
  final InternetAddress addr;
  final int port;
  final int lastMs;

  /// When it last relayed somebody else's announce, 0 for never.
  final int relayedMs;
  _LanPeer(this.addr, this.port, this.lastMs, this.relayedMs);
}
