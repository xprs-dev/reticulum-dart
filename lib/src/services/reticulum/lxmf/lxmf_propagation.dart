/*
 * An LXMF propagation node, as LXMF 1.x clients (Sideband, NomadNet,
 * MeshChat) and nodes (lxmd) speak to one: a mailbox for SEALED messages.
 *
 * A client that cannot reach a recipient uploads the message, still
 * encrypted to the recipient, to the node it chose; the recipient connects,
 * identifies, and downloads what is held for its delivery address. The node
 * reads nothing but whom an entry is for (its first 16 bytes). That is what
 * an XPRS archiver already is for mail (XPRS.md 12.7), so an archiver runs
 * one of these (app/docs/lxmf.md section 3).
 *
 * The wire, all of it inside a link to `lxmf.propagation`:
 *
 *   announce app data  msgpack [false, now_s, enabled, transfer_limit_kb,
 *                      sync_limit_kb, [cost, flex, peering_cost],
 *                      {0xFE: impl, 0x00: version, 0x01: name},
 *                      [cost, flex, peering_cost]]
 *   upload             a DATA packet (proved) or a Resource holding
 *                      msgpack [time, [entry, ...]]; entry = the message as
 *                      sent (destination hash + body encrypted to it) + a
 *                      32-byte stamp over its transient id
 *   /get [nil, nil]    the transient ids held for the identified client
 *   /get [wants, haves, limit_kb]
 *                      the wanted entries without their stamps, up to the
 *                      limit; the haves are deleted
 *
 * Pure logic: the link plumbing is the router's (lxmf_router.dart), the
 * storage is injected ([LxmfPropagationStore]), so the core keeps entries
 * in a zx store and a test keeps them in memory.
 */
import 'dart:convert';
import 'dart:typed_data';

import '../rns_crypto.dart';
import '../rns_identity.dart';
import '../rns_request.dart';
import 'lxmf.dart';
import 'lxmf_msgpack.dart';
import 'lxmf_stamp.dart';

/// Answers LXMF sends instead of data when a request cannot be served
/// (LXMF LXMPeer.ERROR_*).
class LxmfPropError {
  static const int noIdentity = 0xf0;
  static const int noAccess = 0xf1;
  static const int invalidKey = 0xf3;
  static const int invalidData = 0xf4;
  static const int invalidStamp = 0xf5;
  static const int throttled = 0xf6;
  static const int notFound = 0xfd;
}

/// The request paths a propagation node answers.
const String kLxmfGetPath = '/get';
const String kLxmfOfferPath = '/offer';

/// Smallest possible message: two hashes, a signature, the msgpack frame.
const int kLxmfOverhead = 16 + 16 + 64 + 8 + 8;

/// Announce metadata keys (LXMF PN_META_*).
class LxmfPropMeta {
  static const int version = 0x00;
  static const int name = 0x01;
  static const int implName = 0xFE;
}

/// One held entry, as a store lists it.
class LxmfHeld {
  LxmfHeld(this.transientId, this.size);
  final Uint8List transientId;
  final int size;
}

/// Where a node keeps entries. Every call is keyed; nothing scans the
/// whole store per request (performance.md 8.7).
abstract class LxmfPropagationStore {
  /// Keep [entry] (with its stamp) for [destHash]. False when it was already
  /// held or refused (over the cap).
  Future<bool> put(Uint8List transientId, Uint8List destHash, Uint8List entry,
      int stampValue);

  Future<bool> has(Uint8List transientId);

  /// What is held for [destHash], smallest first.
  Future<List<LxmfHeld>> heldFor(Uint8List destHash);

  /// The entry with its stamp, or null.
  Future<Uint8List?> get(Uint8List transientId);

  /// Drop [transientId] if it is held for [destHash].
  Future<bool> remove(Uint8List transientId, Uint8List destHash);
}

/// Entries in memory, bounded by bytes and age, oldest out first. For tests
/// and for a host with no storage; the core passes a zx-backed store.
class LxmfMemoryPropagationStore implements LxmfPropagationStore {
  LxmfMemoryPropagationStore({
    this.maxBytes = 16 * 1024 * 1024,
    this.maxAge = const Duration(days: 30),
    DateTime Function()? now,
  }) : _now = now ?? DateTime.now;

  final int maxBytes;
  final Duration maxAge;
  final DateTime Function() _now;

  final Map<String, _MemEntry> _byId = {};
  final Map<String, Set<String>> _byDest = {};
  int _bytes = 0;

  int get bytes => _bytes;
  int get count => _byId.length;

  static String _hex(List<int> b) =>
      b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

  @override
  Future<bool> put(Uint8List transientId, Uint8List destHash, Uint8List entry,
      int stampValue) async {
    final id = _hex(transientId);
    if (_byId.containsKey(id)) return false;
    if (entry.length > maxBytes) return false;
    _expire();
    while (_bytes + entry.length > maxBytes && _byId.isNotEmpty) {
      _drop(_byId.keys.first); // insertion order: the oldest
    }
    final dest = _hex(destHash);
    _byId[id] = _MemEntry(dest, entry, _now());
    (_byDest[dest] ??= <String>{}).add(id);
    _bytes += entry.length;
    return true;
  }

  @override
  Future<bool> has(Uint8List transientId) async =>
      _byId.containsKey(_hex(transientId));

  @override
  Future<List<LxmfHeld>> heldFor(Uint8List destHash) async {
    _expire();
    final ids = _byDest[_hex(destHash)] ?? const <String>{};
    final out = [
      for (final id in ids)
        LxmfHeld(_unhex(id), _byId[id]!.entry.length),
    ]..sort((a, b) => a.size.compareTo(b.size));
    return out;
  }

  @override
  Future<Uint8List?> get(Uint8List transientId) async =>
      _byId[_hex(transientId)]?.entry;

  @override
  Future<bool> remove(Uint8List transientId, Uint8List destHash) async {
    final id = _hex(transientId);
    final e = _byId[id];
    if (e == null || e.dest != _hex(destHash)) return false;
    _drop(id);
    return true;
  }

  void _expire() {
    final cutoff = _now().subtract(maxAge);
    final old = [
      for (final e in _byId.entries)
        if (e.value.at.isBefore(cutoff)) e.key,
    ];
    old.forEach(_drop);
  }

  void _drop(String id) {
    final e = _byId.remove(id);
    if (e == null) return;
    _bytes -= e.entry.length;
    final s = _byDest[e.dest];
    s?.remove(id);
    if (s != null && s.isEmpty) _byDest.remove(e.dest);
  }

  static Uint8List _unhex(String h) => Uint8List.fromList([
        for (var i = 0; i < h.length; i += 2)
          int.parse(h.substring(i, i + 2), radix: 16),
      ]);
}

class _MemEntry {
  _MemEntry(this.dest, this.entry, this.at);
  final String dest;
  final Uint8List entry;
  final DateTime at;
}

/// What one upload did.
class LxmfIngest {
  int accepted = 0;
  int duplicate = 0;
  int badStamp = 0;
  int tooBig = 0;
  int refused = 0;
  int forUs = 0;
  bool get allStamped => badStamp == 0;
}

/// The node: its announce, uploads in, `/get` out.
class LxmfPropagationNode {
  LxmfPropagationNode({
    required this.identity,
    required this.store,
    this.name = '',
    this.version = '',
    this.stampCost = 16,
    this.stampFlex = 0,
    this.peeringCost = 23,
    this.transferLimitKb = 256,
    this.syncLimitKb = 10240,
    this.onForUs,
    this.log,
  });

  final RnsIdentity identity;
  final LxmfPropagationStore store;

  /// Shown by clients in their node list (the station's callsign).
  final String name;
  final String version;

  /// Whole costs only (lxmf_stamp.dart): what a client's stamp must prove,
  /// how far below it we still take, and what a peer's key must prove.
  final int stampCost;
  final int stampFlex;
  final int peeringCost;

  /// Largest single message and largest batch we take, in kilobytes of
  /// 1000 bytes (as LXMF counts them).
  final int transferLimitKb;
  final int syncLimitKb;

  /// An uploaded entry addressed to our own delivery destination: handed
  /// over as the message as sent (destination hash + encrypted body), for
  /// the router to open and deliver, instead of being kept.
  final Future<void> Function(Uint8List lxmfData)? onForUs;
  final void Function(String msg)? log;

  late final Uint8List destHash =
      RnsDestination.hash(identity, kLxmfApp, kLxmfPropagationAspects);
  late final Uint8List _ourDelivery =
      RnsDestination.hash(identity, kLxmfApp, kLxmfDeliveryAspects);

  // Counters for /api/rns/status (lxmfProp).
  int uploads = 0;
  int stored = 0;
  int duplicates = 0;
  int badStamps = 0;
  int tooBig = 0;
  int refused = 0;
  int listed = 0;
  int served = 0;
  int purged = 0;

  Map<String, Object?> stats() => {
        'uploads': uploads,
        'stored': stored,
        'duplicates': duplicates,
        'badStamps': badStamps,
        'tooBig': tooBig,
        'refused': refused,
        'listed': listed,
        'served': served,
        'purged': purged,
      };

  /// The announce app data. [enabled] false says the node is going away
  /// (clients stop choosing it) while still being announced.
  Uint8List appData({bool enabled = true, DateTime? now}) {
    final t = (now ?? DateTime.now()).millisecondsSinceEpoch ~/ 1000;
    final costs = [stampCost, stampFlex, peeringCost];
    final meta = <Object?, Object?>{
      LxmfPropMeta.implName: 'xprs',
      LxmfPropMeta.version: version,
      if (name.isNotEmpty)
        LxmfPropMeta.name: Uint8List.fromList(utf8.encode(name)),
    };
    return msgpackEncode([
      false,
      t,
      enabled,
      transferLimitKb,
      syncLimitKb,
      costs,
      meta,
      costs,
    ]);
  }

  /// Take an upload: the decoded msgpack `[time, [entry, ...]]` of a link
  /// packet or a Resource. Null when it is not one.
  Future<LxmfIngest?> ingest(Object? decoded) async {
    if (decoded is! List || decoded.length < 2) return null;
    final entries = decoded[1];
    if (entries is! List) return null;
    uploads++;
    final r = LxmfIngest();
    final minCost = stampCost - stampFlex;
    for (final e in entries) {
      if (e is! List<int>) {
        r.badStamp++;
        continue;
      }
      final entry = e is Uint8List ? e : Uint8List.fromList(e);
      if (entry.length > transferLimitKb * 1000) {
        r.tooBig++;
        continue;
      }
      if (entry.length <= kLxmfOverhead + kLxmfStampSize) {
        r.badStamp++;
        continue;
      }
      final cut = entry.length - kLxmfStampSize;
      final lxmfData = Uint8List.sublistView(entry, 0, cut);
      final stamp = Uint8List.sublistView(entry, cut);
      final tid = RnsCrypto.fullHash(lxmfData);
      if (!lxmfStampValid(tid, stamp, minCost)) {
        r.badStamp++;
        continue;
      }
      final dest = Uint8List.sublistView(lxmfData, 0, 16);
      if (RnsCrypto.constantTimeEquals(dest, _ourDelivery)) {
        r.forUs++;
        await onForUs?.call(Uint8List.fromList(lxmfData));
        continue;
      }
      if (await store.has(tid)) {
        r.duplicate++;
        continue;
      }
      final kept = await store.put(tid, Uint8List.fromList(dest),
          Uint8List.fromList(entry), lxmfStampValue(tid, stamp));
      if (kept) {
        r.accepted++;
      } else {
        r.refused++;
      }
    }
    stored += r.accepted;
    duplicates += r.duplicate;
    badStamps += r.badStamp;
    tooBig += r.tooBig;
    refused += r.refused;
    return r;
  }

  /// Answer `/get` from [remote], the identity the client proved on the link
  /// (null when it did not identify).
  Future<Object?> answerGet(Object? data, RnsIdentity? remote) async {
    if (remote == null) return LxmfPropError.noIdentity;
    if (data is! List || data.length < 2) return LxmfPropError.invalidData;
    final dest =
        RnsDestination.hash(remote, kLxmfApp, kLxmfDeliveryAspects);
    final wants = data[0];
    final haves = data[1];
    if (wants == null && haves == null) {
      listed++;
      return [for (final h in await store.heldFor(dest)) h.transientId];
    }
    if (haves is List) {
      for (final h in haves) {
        if (h is! List<int>) continue;
        if (await store.remove(Uint8List.fromList(h), dest)) purged++;
      }
    }
    final out = <Uint8List>[];
    if (wants is List && wants.isNotEmpty) {
      double? limit;
      if (data.length >= 3 && data[2] is num) {
        limit = (data[2] as num).toDouble() * 1000;
      }
      const perEntry = 16;
      var total = 24;
      final mine = {
        for (final h in await store.heldFor(dest)) _hex(h.transientId),
      };
      for (final w in wants) {
        if (w is! List<int>) continue;
        final id = Uint8List.fromList(w);
        if (!mine.contains(_hex(id))) continue;
        final entry = await store.get(id);
        if (entry == null) continue;
        final next = total + entry.length + perEntry;
        if (limit != null && next > limit) continue;
        out.add(Uint8List.sublistView(
            entry, 0, entry.length - kLxmfStampSize));
        total = next;
      }
      served += out.length;
    }
    return out;
  }

  static String _hex(List<int> b) =>
      b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();
}

/// Read a propagation node's announce app data: null when it is not one a
/// client would use (fewer than 7 items, as LXMF refuses).
class LxmfPropAnnounce {
  LxmfPropAnnounce._(this.timebase, this.enabled, this.transferLimitKb,
      this.syncLimitKb, this.stampCost, this.stampFlex, this.peeringCost,
      this.name, this.impl);
  final int timebase;
  final bool enabled;
  final int transferLimitKb;
  final int syncLimitKb;
  final num stampCost;
  final num stampFlex;
  final num peeringCost;
  final String name;
  final String impl;

  static LxmfPropAnnounce? parse(Object? decoded) {
    if (decoded is! List || decoded.length < 7) return null;
    final costs = decoded.length > 7 && decoded[7] is List
        ? decoded[7] as List
        : decoded[5];
    final meta = decoded[6];
    if (decoded[1] is! num ||
        decoded[2] is! bool ||
        decoded[3] is! num ||
        decoded[4] is! num ||
        costs is! List ||
        costs.length < 3 ||
        meta is! Map) {
      return null;
    }
    String text(Object? v) => v is List<int>
        ? utf8.decode(v, allowMalformed: true)
        : v is String
            ? v
            : '';
    return LxmfPropAnnounce._(
      (decoded[1] as num).toInt(),
      decoded[2] as bool,
      (decoded[3] as num).toInt(),
      (decoded[4] as num).toInt(),
      costs[0] as num,
      costs[1] as num,
      costs[2] as num,
      text(meta[LxmfPropMeta.name]),
      text(meta[LxmfPropMeta.implName]),
    );
  }
}


/// Fetch the messages a propagation node holds for [me] over [client] (a
/// request client to the node's `lxmf.propagation` destination), as an LXMF
/// client does: identify, list, fetch up to [max], then tell the node which
/// we have so it drops them. Each message as the node keeps it (destination
/// hash + body encrypted to us), for `LxmfRouter.deliverPropagated`. Empty
/// on any refusal (an error code instead of a list) or silence.
Future<List<Uint8List>> lxmfFetchFromNode(RnsRequestClient client, RnsIdentity me,
    {int max = 64, Duration timeout = const Duration(seconds: 60)}) async {
  if (!await client.identify(me)) return const [];
  var listed = await client.request('/get', [null, null], timeout: timeout);
  if (listed == LxmfPropError.noIdentity) {
    // The identify and the request left together; a node that checks the
    // signature before reading on (XPRS 1.17 does) answered the request
    // first. Once more, after it has.
    await Future<void>.delayed(const Duration(milliseconds: 500));
    listed = await client.request('/get', [null, null], timeout: timeout);
  }
  if (listed is! List || listed.isEmpty) return const [];
  final wants = <Uint8List>[
    for (final t in listed.take(max))
      if (t is List<int>) Uint8List.fromList(t),
  ];
  final got = await client.request('/get', [wants, <Object>[]], timeout: timeout);
  if (got is! List) return const [];
  final out = <Uint8List>[
    for (final m in got)
      if (m is List<int> && m.length > 16) Uint8List.fromList(m),
  ];
  // What we hold, by transient id (the hash of the message as kept), so the
  // node purges exactly those.
  final haves = [for (final m in out) RnsCrypto.fullHash(m)];
  if (haves.isNotEmpty) {
    await client.request('/get', [null, haves], timeout: timeout);
  }
  return out;
}
