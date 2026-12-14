/*
 * Network stamps (Reticulum 1.6, RNS/Stamps.py): proof of work bound to a
 * destination (announces), to a path request's tag, or to a link request's
 * key, so a node cannot flood the network for free.
 *
 * A stamp's value is how many leading zero bits sha256(workblock + stamp)
 * has, refined to 1/256 bit by the mantissa table [tab]; a stamp is valid
 * for a cost when the hash, read as a big-endian number, is at most the
 * cost's target. Costs travel as two bytes: integer part, then 1/256ths.
 *
 * Network stamps use no workblock expansion: the workblock is the material
 * itself (stamp_workblock(material, expand_rounds=0)).
 *
 * Generation runs on its own isolate (rns_stamps_work.dart): an announce stamp at cost 25 is ~2^25
 * hashes, tens of seconds once per destination (kept by the caller), and a
 * path request's at 15.8 ~2^16.
 */
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;

import 'rns_stamps_work.dart';

class RnsStamps {
  RnsStamps._();

  /// Bytes of a network stamp (announces, path requests).
  static const int stampLength = 14;

  /// An announce's stamp block at the end of its app_data: marker, flags,
  /// the stamp, then the link request cost as 1/256ths and integer part.
  static const int extHeaderLength = 2;
  static const int lrCostLength = 2;
  static const int extPayloadLength =
      extHeaderLength + stampLength + lrCostLength;

  /// The block's first byte; never at a msgpack object boundary.
  static const int extMarker = 0xC1;

  /// Hard caps on costs (Transport.STAMP_COST_CAP, LINK_COST_CAP).
  static const int costCap = 100;
  static const int linkCostCap = 40;

  /// Reticulum 1.6.2's defaults (Transport.py).
  static const double destinationCost = 23.5;
  static const double destinationValue = 25.0;
  static const double pathRequestCost = 15.8;
  static const double pathRequestValue = 15.8;
  static const double linkRequestCost = 12.5;

  /// What an announce's stamp must meet to be taken off its app_data
  /// (Interface.destination_cost's default).
  static double announceCost = destinationCost;

  /// Drop announces without a valid stamp, as Reticulum 1.6.2 does. Off
  /// while nodes that do not read stamps are still around: they would take
  /// a stamp for part of the app_data.
  static bool enforceAnnounces = false;

  /// Stamp the path requests this node sends, as Reticulum 1.6 does: a
  /// 1.6.2 transport node drops an unstamped one. Older nodes read the first
  /// 48 bytes and ignore the rest.
  static bool stampPathRequests = true;

  /// Drop path requests without a valid stamp ([pathRequestCost]), as
  /// Reticulum 1.6.2 does. Off while nodes that do not stamp are around.
  static bool enforcePathRequests = false;

  /// Whether a path request (dest | transport id | tag | 0xC1 0x00 stamp)
  /// carries a stamp worth [pathRequestCost].
  static bool pathRequestStamped(Uint8List data) {
    const dl = 16;
    if (data.length != 3 * dl + extHeaderLength + stampLength) return false;
    if (data[3 * dl] != extMarker) return false;
    final stamp = Uint8List.sublistView(data, 3 * dl + extHeaderLength);
    return valid(
        stamp,
        pathRequestCost,
        pathRequestMaterial(Uint8List.sublistView(data, 0, dl),
            Uint8List.sublistView(data, 2 * dl, 3 * dl)));
  }

  static const int mantissaBits = 33;
  static const int costFpBits = 8;
  static const int costFp = 1 << costFpBits;

  /// The normalised mantissas of the 256 grid points of one bit of value.
  /// Authoritative: copied from RNS/Stamps.py, never computed (the test
  /// checks its digest against Python's TAB_DIGEST).
  static const List<int> tab = [
    0x200000000, 0x201635f4b, 0x202c7b53f, 0x2042d0287, 0x2059347ce, 0x206fa85c2,
    0x20862bd0d, 0x209cbee5e, 0x20b361a62, 0x20ca141c7, 0x20e0d653b, 0x20f7a856e,
    0x210e8a30e, 0x21257becc, 0x213c7d958, 0x21538f363, 0x216ab0d9f, 0x2181e28bc,
    0x21992456e, 0x21b076467, 0x21c7d865a, 0x21df4abfb, 0x21f6cd5ff, 0x220e6051a,
    0x222603a02, 0x223db756b, 0x22557b80d, 0x226d5029e, 0x2285355d5, 0x229d2b269,
    0x22b531914, 0x22cd48a8e, 0x22e57078f, 0x22fda90d2, 0x2315f2711, 0x232e4cb06,
    0x2346b7d6d, 0x235f33f02, 0x2377c1080, 0x23905f2a5, 0x23a90e62d, 0x23c1cebd6,
    0x23daa045f, 0x23f383087, 0x240c7710c, 0x24257c6af, 0x243e9322f, 0x2457bb44f,
    0x2470f4dce, 0x248a3ff70, 0x24a39c9f6, 0x24bd0ae23, 0x24d68acbc, 0x24f01c683,
    0x2509bfc3e, 0x252374eb2, 0x253d3bea3, 0x255714cda, 0x2570ffa1b, 0x258afc72e,
    0x25a50b4dc, 0x25bf2c3ec, 0x25d95f527, 0x25f3a4957, 0x260dfc146, 0x262865dbd,
    0x2642e1f89, 0x265d70775, 0x26781164c, 0x2692c4cdc, 0x26ad8abf2, 0x26c86345b,
    0x26e34e6e7, 0x26fe4c463, 0x27195cda0, 0x27348036e, 0x274fb669c, 0x276aff7fd,
    0x27865b862, 0x27a1ca89d, 0x27bd4c982, 0x27d8e1be3, 0x27f48a095, 0x28104586c,
    0x282c1443e, 0x2847f64e1, 0x2863ebb2a, 0x287ff47f0, 0x289c10c0c, 0x28b840854,
    0x28d483da3, 0x28f0dacd1, 0x290d456b8, 0x2929c3c32, 0x294655e1a, 0x2962fbd4d,
    0x297fb5aa6, 0x299c83702, 0x29b96533f, 0x29d65b03b, 0x29f364ed3, 0x2a1082fe8,
    0x2a2db5459, 0x2a4afbd07, 0x2a6856ad3, 0x2a85c5e9e, 0x2aa34994b, 0x2ac0e1bbd,
    0x2ade8e6d6, 0x2afc4fb7c, 0x2b1a25a92, 0x2b38104ff, 0x2b560fba9, 0x2b7423f75,
    0x2b924d14b, 0x2bb08b213, 0x2bcede2b5, 0x2bed4641b, 0x2c0bc372e, 0x2c2a55cd9,
    0x2c48fd607, 0x2c67ba3a3, 0x2c868c699, 0x2ca573fd7, 0x2cc47104a, 0x2ce3838e1,
    0x2d02aba89, 0x2d21e9633, 0x2d413cccf, 0x2d60a5f4e, 0x2d8024ea1, 0x2d9fb9bba,
    0x2dbf6478c, 0x2ddf2530b, 0x2dfefbf2a, 0x2e1ee8cde, 0x2e3eebd1d, 0x2e5f050dd,
    0x2e7f34914, 0x2e9f7a6ba, 0x2ebfd6ac8, 0x2ee049635, 0x2f00d29fb, 0x2f2172715,
    0x2f4228e7d, 0x2f62f612e, 0x2f83da026, 0x2fa4d4c5f, 0x2fc5e66d9, 0x2fe70f092,
    0x30084ea87, 0x3029a55ba, 0x304b13329, 0x306c983d7, 0x308e348c4, 0x30afe82f3,
    0x30d1b3368, 0x30f395b26, 0x31158fb31, 0x3137a148f, 0x3159ca845, 0x317c0b75a,
    0x319e642d6, 0x31c0d4bc1, 0x31e35d322, 0x3205fda05, 0x3228b6172, 0x324b86a75,
    0x326e6f619, 0x32917056b, 0x32b489979, 0x32d7bb34e, 0x32fb053fb, 0x331e67c8f,
    0x3341e2e19, 0x3365769aa, 0x338923054, 0x33ace8329, 0x33d0c633c, 0x33f4bd1a0,
    0x3418ccf6b, 0x343cf5db1, 0x346137d89, 0x348593008, 0x34aa07647, 0x34ce9515e,
    0x34f33c266, 0x3517fca78, 0x353cd6aaf, 0x3561ca426, 0x3586d77fa, 0x35abfe747,
    0x35d13f32b, 0x35f699cc4, 0x361c0e531, 0x36419cd93, 0x366745709, 0x368d082b6,
    0x36b2e51bc, 0x36d8dc53e, 0x36feede5f, 0x372519e44, 0x374b60614, 0x3771c16f3,
    0x37983d209, 0x37bed387e, 0x37e584b7a, 0x380c50c28, 0x383337bb0, 0x385a39b3f,
    0x388156bff, 0x38a88ef1f, 0x38cfe25ca, 0x38f751131, 0x391edb280, 0x394680aea,
    0x396e41b9d, 0x39961e5cd, 0x39be16aab, 0x39e62ab6b, 0x3a0e5a940, 0x3a36a6561,
    0x3a5f0e101, 0x3a8791d59, 0x3ab031b9f, 0x3ad8edd0c, 0x3b01c62d9, 0x3b2abae3f,
    0x3b53cc07b, 0x3b7cf9ac7, 0x3ba643e60, 0x3bcfaac83, 0x3bf92e66f, 0x3c22ced63,
    0x3c4c8c29e, 0x3c7666762, 0x3ca05dcf1, 0x3cca7248c, 0x3cf4a3f78, 0x3d1ef2ef9,
    0x3d495f454, 0x3d73e90cf, 0x3d9e905b1, 0x3dc955443, 0x3df437dcc, 0x3e1f38396,
    0x3e4a566ed, 0x3e759291b, 0x3ea0ecb6d, 0x3ecc64f31, 0x3ef7fb5b3, 0x3f23b0044,
    0x3f4f83033, 0x3f7b746d2, 0x3fa784571, 0x3fd3b2d65
  ];

  // ── Costs ───────────────────────────────────────────────────────────────

  /// A cost in 1/256ths, rounded, within the cap.
  static int costToFp(double cost) {
    final v = (cost * costFp + 0.5).floor();
    return v < 0 ? 0 : (v > costCap * costFp ? costCap * costFp : v);
  }

  static double costFromFp(int fp) => fp / costFp;

  static double quantize(double cost) => costFromFp(costToFp(cost));

  /// Integer part, then 1/256ths.
  static Uint8List costToBytes(double cost) {
    final fp = costToFp(cost);
    return Uint8List.fromList([(fp >> costFpBits) & 0xff, fp & 0xff]);
  }

  static double costFromBytes(int intPart, int fraction) =>
      costFromFp((intPart << costFpBits) | fraction);

  /// The largest hash, as a number, a stamp of [fp] may have.
  static BigInt targetFromFp(int fp) {
    if (fp < 0 || fp > costCap * costFp) {
      throw RangeError.range(fp, 0, costCap * costFp, 'fp');
    }
    final rest = 256 * costFp - fp;
    final i = rest ~/ costFp;
    final f = rest % costFp;
    return (BigInt.from(tab[f]) << i) >> mantissaBits;
  }

  /// [targetFromFp] as 32 big-endian bytes, or null when every hash meets
  /// it (cost 0).
  static Uint8List? targetBytes(double cost) {
    final t = targetFromFp(costToFp(cost));
    if (t.bitLength > 256) return null;
    final out = Uint8List(32);
    var v = t;
    for (var i = 31; i >= 0; i--) {
      out[i] = (v & BigInt.from(0xff)).toInt();
      v = v >> 8;
    }
    return out;
  }

  // ── Checking ────────────────────────────────────────────────────────────

  static Uint8List _hash(List<int> workblock, List<int> stamp) =>
      Uint8List.fromList(crypto.sha256.convert([...workblock, ...stamp]).bytes);

  /// Whether [stamp] meets [cost] for [workblock].
  static bool valid(List<int> stamp, double cost, List<int> workblock) {
    final target = targetBytes(cost);
    if (target == null) return true;
    return _atMost(_hash(workblock, stamp), target);
  }

  /// Stamp this node's announces (cost [destinationValue]), as Reticulum
  /// 1.6 does: a 1.6.2 node drops an unstamped announce. Off until the
  /// fleet strips stamps: an older XPRS node reads the 18 bytes as part of
  /// the app_data.
  static bool stampAnnounces = false;

  /// Destinations of this node whose announces are stamped while
  /// [stampAnnounces] is off: chosen by the host for one purpose (a bridge
  /// to Sideband or NomadNet users needs its LXMF address known to Python
  /// RNS 1.6.2, which drops unstamped announces). An older XPRS node reads
  /// the stamp as part of the app_data, so nothing is in here by default.
  /// Keyed by destination hash (hex).
  static final Set<String> stampDestinations = {};

  /// Whether [destHash]'s announce is to be stamped.
  static bool stamps(List<int> destHash) =>
      stampAnnounces || stampDestinations.contains(_key(destHash));

  /// Where a host keeps destination stamps across restarts (found once per
  /// destination; about a second on a desktop). Keyed by destination hash.
  static Uint8List? Function(String destHex)? loadStamp;
  static void Function(String destHex, Uint8List stamp)? saveStamp;

  static final Map<String, Future<Uint8List?>> _destStamps = {};

  /// The stamp of a destination of this node: kept, else found once.
  static Future<Uint8List?> destinationStamp(
      Uint8List destHash, Uint8List publicKey, Uint8List nameHash) {
    final k = _key(destHash);
    return _destStamps.putIfAbsent(k, () async {
      final material = destinationMaterial(destHash, publicKey, nameHash);
      final kept = loadStamp?.call(k);
      if (kept != null && valid(kept, destinationCost, material)) return kept;
      final st = await generate(material, destinationValue);
      if (st != null) saveStamp?.call(k, st);
      return st;
    });
  }

  /// Stamp link requests to destinations that announced a link cost, as
  /// Reticulum 1.6 does (a 1.6.2 destination refuses an unstamped one).
  static bool stampLinkRequests = true;

  // The link cost each destination announced with a valid stamp (Python's
  // Identity.recall_link_cost), newest last, bounded.
  static final Map<String, double> _linkCosts = {};
  static const int _linkCostsMax = 4096;

  static String _key(List<int> d) =>
      [for (final b in d) b.toRadixString(16).padLeft(2, '0')].join();

  /// Remember the link cost [destHash] announced.
  static void noteLinkCost(List<int> destHash, double cost) {
    final k = _key(destHash);
    _linkCosts.remove(k);
    _linkCosts[k] = cost;
    if (_linkCosts.length > _linkCostsMax) {
      _linkCosts.remove(_linkCosts.keys.first);
    }
  }

  /// The link cost [destHash] announced, null when it announced none.
  static double? linkCostOf(List<int> destHash) => _linkCosts[_key(destHash)];

  /// Whether sha256([workblock] + [stamp]) is at most [target] (from
  /// [targetBytes]).
  static bool meets(List<int> workblock, List<int> stamp, Uint8List target) =>
      _atMost(_hash(workblock, stamp), target);

  static bool _atMost(List<int> h, List<int> target) {
    for (var i = 0; i < 32; i++) {
      if (h[i] != target[i]) return h[i] < target[i];
    }
    return true;
  }

  /// The value of [stamp] for [workblock], floored onto the 1/256 grid
  /// (Stamps.stamp_value): leading zero bits, less how far the mantissa has
  /// climbed toward the next one.
  static double value(List<int> workblock, List<int> stamp) {
    final h = _hash(workblock, stamp);
    var hn = BigInt.zero;
    for (final b in h) {
      hn = (hn << 8) | BigInt.from(b);
    }
    if (hn == BigInt.zero) return 256;
    const nb = mantissaBits + 1;
    final bl = hn.bitLength;
    final lz = 256 - bl;
    final mn = (bl > nb ? hn >> (bl - nb) : hn << (nb - bl)).toInt();
    var lo = 0, hi = tab.length; // bisect_right
    while (lo < hi) {
      final mid = (lo + hi) >> 1;
      if (mn < tab[mid]) {
        hi = mid;
      } else {
        lo = mid + 1;
      }
    }
    return costFromFp(((lz + 1) << costFpBits) - lo);
  }

  // ── Announces ───────────────────────────────────────────────────────────

  /// What an announce's stamp covers: the destination, its key, its name.
  static Uint8List destinationMaterial(
          List<int> destHash, List<int> publicKey, List<int> nameHash) =>
      Uint8List.fromList([...destHash, ...publicKey, ...nameHash]);

  /// The block appended to an announce's app_data.
  static Uint8List extPayload(List<int> stamp, double linkCost) {
    final c = costToBytes(linkCost.clamp(0, costCap).toDouble());
    return Uint8List.fromList([extMarker, 0x00, ...stamp, c[1], c[0]]);
  }

  // ── Path requests ───────────────────────────────────────────────────────

  static Uint8List pathRequestMaterial(List<int> destHash, List<int> tag) =>
      Uint8List.fromList([...destHash, ...tag]);

  // ── Generation ──────────────────────────────────────────────────────────

  /// A stamp of [size] bytes meeting [cost] for [material], found on its own
  /// isolate; null when not found within [maxRounds] (0: no limit).
  static Future<Uint8List?> generate(Uint8List material, double cost,
      {int size = stampLength, int maxRounds = 0}) {
    final target = targetBytes(cost);
    if (target == null) return Future.value(Uint8List(size));
    final seed = Random.secure();
    final start = Uint8List.fromList(
        List<int>.generate(size, (_) => seed.nextInt(256)));
    return stampWork(
        () => searchStamp(material, target, start, maxRounds: maxRounds));
  }

  /// The search [generate] runs: candidates counted up from [start] (any
  /// stamp is as good as another; the hash decides), each hashed from the
  /// state after [material]'s whole blocks.
  static Uint8List? searchStamp(
      Uint8List material, Uint8List target, Uint8List start,
      {int maxRounds = 0}) {
    final h = PrefixSha256(material, start.length);
    final cand = Uint8List.fromList(start);
    final t = Uint32List(8);
    for (var i = 0; i < 8; i++) {
      t[i] = (target[i * 4] << 24) |
          (target[i * 4 + 1] << 16) |
          (target[i * 4 + 2] << 8) |
          target[i * 4 + 3];
    }
    for (var round = 0; maxRounds == 0 || round < maxRounds; round++) {
      final d = h.digestWords(cand);
      var ok = true;
      for (var i = 0; i < 8; i++) {
        if (d[i] != t[i]) {
          ok = d[i] < t[i];
          break;
        }
      }
      if (ok) return Uint8List.fromList(cand);
      // Count up, last byte first.
      for (var i = cand.length - 1; i >= 0; i--) {
        cand[i] = (cand[i] + 1) & 0xff;
        if (cand[i] != 0) break;
      }
    }
    return null;
  }
}

/// SHA-256 of a fixed prefix followed by a suffix of fixed length, the
/// prefix's whole 64-byte blocks compressed once: the inner loop of stamp
/// generation hashes only what changes.
class PrefixSha256 {
  PrefixSha256(Uint8List prefix, this.suffixLength)
      : _tailLen = prefix.length % 64,
        _totalLen = prefix.length + suffixLength {
    final whole = prefix.length - _tailLen;
    for (var off = 0; off < whole; off += 64) {
      _compress(_state, prefix, off);
    }
    final total = _tailLen + suffixLength + 1 + 8;
    final padded = (total + 63) & ~63;
    _block = Uint8List(padded);
    _block.setRange(0, _tailLen, prefix, whole);
    _block[_tailLen + suffixLength] = 0x80;
    final bits = _totalLen * 8;
    for (var i = 0; i < 8; i++) {
      _block[padded - 1 - i] = (bits >> (8 * i)) & 0xff;
    }
  }

  final int suffixLength;
  final int _tailLen;
  final int _totalLen;
  final Uint32List _state = Uint32List.fromList(const [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);
  late final Uint8List _block;
  final Uint32List _work = Uint32List(8);

  /// The digest of prefix + [suffix], as eight big-endian words. The list
  /// is reused by the next call.
  Uint32List digestWords(Uint8List suffix) {
    _block.setRange(_tailLen, _tailLen + suffixLength, suffix);
    _work.setAll(0, _state);
    for (var off = 0; off < _block.length; off += 64) {
      _compress(_work, _block, off);
    }
    return _work;
  }

  /// The digest as bytes.
  Uint8List digest(Uint8List suffix) {
    final w = digestWords(suffix);
    final out = Uint8List(32);
    for (var i = 0; i < 8; i++) {
      out[i * 4] = w[i] >> 24;
      out[i * 4 + 1] = (w[i] >> 16) & 0xff;
      out[i * 4 + 2] = (w[i] >> 8) & 0xff;
      out[i * 4 + 3] = w[i] & 0xff;
    }
    return out;
  }

  static final Uint32List _w = Uint32List(64);

  static const List<int> _k = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ];

  static int _rotr(int x, int n) => ((x >> n) | (x << (32 - n))) & 0xffffffff;

  static void _compress(Uint32List s, Uint8List b, int off) {
    final w = _w;
    for (var i = 0; i < 16; i++) {
      final j = off + i * 4;
      w[i] = (b[j] << 24) | (b[j + 1] << 16) | (b[j + 2] << 8) | b[j + 3];
    }
    for (var i = 16; i < 64; i++) {
      final x = w[i - 15], y = w[i - 2];
      final s0 = _rotr(x, 7) ^ _rotr(x, 18) ^ (x >> 3);
      final s1 = _rotr(y, 17) ^ _rotr(y, 19) ^ (y >> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & 0xffffffff;
    }
    var a = s[0], bb = s[1], c = s[2], d = s[3];
    var e = s[4], f = s[5], g = s[6], h = s[7];
    for (var i = 0; i < 64; i++) {
      final s1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25);
      final ch = (e & f) ^ ((~e & 0xffffffff) & g);
      final t1 = (h + s1 + ch + _k[i] + w[i]) & 0xffffffff;
      final s0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22);
      final maj = (a & bb) ^ (a & c) ^ (bb & c);
      final t2 = (s0 + maj) & 0xffffffff;
      h = g;
      g = f;
      f = e;
      e = (d + t1) & 0xffffffff;
      d = c;
      c = bb;
      bb = a;
      a = (t1 + t2) & 0xffffffff;
    }
    s[0] = (s[0] + a) & 0xffffffff;
    s[1] = (s[1] + bb) & 0xffffffff;
    s[2] = (s[2] + c) & 0xffffffff;
    s[3] = (s[3] + d) & 0xffffffff;
    s[4] = (s[4] + e) & 0xffffffff;
    s[5] = (s[5] + f) & 0xffffffff;
    s[6] = (s[6] + g) & 0xffffffff;
    s[7] = (s[7] + h) & 0xffffffff;
  }
}
