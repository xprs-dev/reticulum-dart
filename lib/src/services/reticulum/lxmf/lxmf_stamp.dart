/*
 * LXMF stamps: the small proof of work LXMF asks before it spends storage or
 * attention on somebody else's message (RNS 1.x Stamps, LXMF LXStamper).
 *
 * A stamp is 32 bytes such that SHA-256(material + stamp), read as a
 * big-endian number, is at most 2^(256 - cost). The material is what the
 * stamp is for: a propagated message's transient id (SHA-256 of the message
 * as stored), or for peering the two nodes' identity hashes side by side.
 * Since RNS 1.x the workblock is the material itself ("not expanded"); the
 * older expanded workblock is only accepted by nodes in transition and is
 * not made or checked here.
 *
 * Costs are whole numbers here. RNS 1.x also allows fractional costs (a
 * table of mantissas); a node of ours announces whole costs only, so the
 * stamps it checks never need the table.
 */
import 'dart:math';
import 'dart:typed_data';

import '../rns_crypto.dart';

/// The size of a stamp and of a peering key.
const int kLxmfStampSize = 32;

/// How many leading zero bits SHA-256(material + stamp) has: the work the
/// stamp proves, as RNS counts it (256 for an all-zero hash).
int lxmfStampValue(Uint8List material, Uint8List stamp) {
  final h = RnsCrypto.fullHash([...material, ...stamp]);
  var bits = 0;
  for (final b in h) {
    if (b == 0) {
      bits += 8;
      continue;
    }
    var v = b;
    while (v & 0x80 == 0) {
      bits++;
      v <<= 1;
    }
    return bits;
  }
  return bits;
}

/// Whether [stamp] is good for [cost] over [material]:
/// SHA-256(material + stamp) <= 2^(256 - cost).
bool lxmfStampValid(Uint8List material, Uint8List stamp, int cost) {
  if (stamp.length != kLxmfStampSize) return false;
  if (cost <= 0) return true;
  if (cost > 256) return false;
  // Most stamps are decided by the leading zeros alone; the exact boundary
  // (the hash equal to 2^(256 - cost)) is the one case that needs the number.
  final value = lxmfStampValue(material, stamp);
  if (value >= cost) return true;
  if (value < cost - 1) return false;
  final h = RnsCrypto.fullHash([...material, ...stamp]);
  var n = BigInt.zero;
  for (final b in h) {
    n = (n << 8) | BigInt.from(b);
  }
  return n <= BigInt.one << (256 - cost);
}

/// Find a stamp for [cost] over [material]. About 2^cost hashes: a few
/// milliseconds at 12, under a second at 16 in Dart, minutes past 24. Run it
/// off the UI isolate. [rng] is for tests.
Uint8List lxmfMakeStamp(Uint8List material, int cost, {Random? rng}) {
  final r = rng ?? Random.secure();
  final stamp = Uint8List(kLxmfStampSize);
  for (var i = 0; i < kLxmfStampSize; i++) {
    stamp[i] = r.nextInt(256);
  }
  while (!lxmfStampValid(material, stamp, cost)) {
    // Count up through the stamp as a number: cheaper than fresh random
    // bytes each try, and as good, since SHA-256 does the mixing.
    for (var i = kLxmfStampSize - 1; i >= 0; i--) {
      stamp[i] = (stamp[i] + 1) & 0xFF;
      if (stamp[i] != 0) break;
    }
  }
  return stamp;
}

/// The material a peering key is made over: our identity hash, then theirs
/// (LXMF: the offering node's key proves work for this pair, receiver first).
Uint8List lxmfPeeringMaterial(Uint8List receiverIdHash, Uint8List offererIdHash) =>
    Uint8List.fromList([...receiverIdHash, ...offererIdHash]);
