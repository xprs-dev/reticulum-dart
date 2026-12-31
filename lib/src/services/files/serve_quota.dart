/*
 * ServeQuota — the serving-side budget + anti-abuse guard for the file layer.
 *
 * A node decides how much of its uplink it is willing to spend serving others.
 * Three guards, in order of strength:
 *   1. servingAllowed — a hard off switch (e.g. set false on cellular when the
 *      user opted out of serving on metered data).
 *   2. a GLOBAL daily byte budget (default 1 GB/day) — the hard backstop that
 *      holds even against identity/link rotation.
 *   3. a PER-REQUESTER daily byte budget — so one peer can't drain the whole
 *      budget, plus a manifest refetch window so a peer can't restart the same
 *      full download over and over within a short window (chunks are gated only
 *      by the byte budgets, so a normal chunked download is never blocked).
 *
 * Requester identity over an anonymous link is weak (linkId), so the per-
 * requester guard is best-effort; the global budget is the real protection.
 */
import 'dart:typed_data';

/// Who is asking. Bandwidth belongs to the owner of the device, so the person
/// they know and the person they do not are simply not the same request.
///
///   trusted  = me, my other devices, the people I follow (and, if the owner
///              says so, the people THEY follow). Handing their data back to
///              them is the entire purpose of having kept it — no budget.
///   stranger = everyone else. Generous by default on a machine that
///              volunteered, zero by default on a phone on cellular.
enum Requester { trusted, stranger }

/// Resolve a requester's key (hex pubkey, or a link id when the peer is
/// anonymous) to a trust level. Returning [Requester.stranger] for anything
/// unrecognised is the safe default and is what the fallback does.
typedef TrustLookup = Requester Function(String requester);

class ServeQuota {
  bool enabled; // false = no limiting at all
  bool servingAllowed; // false = decline everything (e.g. on cellular)
  int dailyBudgetBytes; // global cap per day
  int perRequesterBytes; // per-requester cap per day
  Duration manifestRefetchWindow; // refuse repeated full re-downloads

  /// Daily ceiling for **strangers, in aggregate**. The whole hostile-client
  /// budget: one npub cannot eat it (perRequesterBytes still applies underneath)
  /// and a thousand npubs cannot exceed it between them. 0 = serve strangers
  /// nothing at all, which is what a phone on a metered plan should do.
  int strangerDailyBudgetBytes;

  /// How we tell a friend from a stranger. Null = everyone is a stranger, which
  /// is the safe reading of "we were never told".
  TrustLookup? trustOf;

  int _day = 0;
  int _globalToday = 0;
  int _strangerToday = 0;
  final Map<String, int> _perReqToday = {};
  final Map<String, int> _lastManifestMs = {}; // 'requester|shaHex' -> ms

  ServeQuota({
    this.enabled = true,
    this.servingAllowed = true,
    this.dailyBudgetBytes = 1 << 30, // 1 GB
    this.perRequesterBytes = 256 << 20, // 256 MB
    this.strangerDailyBudgetBytes = 512 << 20, // 512 MB to people we don't know
    this.manifestRefetchWindow = const Duration(minutes: 10),
    this.trustOf,
  });

  /// No limit: somebody else decides.
  ServeQuota.none() : this(enabled: false);

  /// Is the file with this hash shared on purpose by the owner of the device
  /// (one of a torrent made here)? The budgets for strangers are for what a
  /// device keeps for others by the way; what is offered to the world is given
  /// while serving is allowed at all.
  bool Function(Uint8List sha)? onPurpose;

  /// What the owner decided about this file whatever the switch and the budgets
  /// say: they let somebody have it. Null for one nobody decided about.
  bool? Function(Uint8List sha, int bytes)? decided;

  Requester _levelOf(String requester) =>
      trustOf?.call(requester) ?? Requester.stranger;

  int get strangerBytesServedToday => _strangerToday;

  /// Lifetime totals — the daily buckets reset at midnight, which is exactly
  /// what a 48-hour graph must NOT do. The host samples deltas of these into an
  /// hourly ring.
  int bytesServedTotal = 0;
  int requestsServedTotal = 0;

  int get bytesServedToday => _globalToday;
  int get remainingToday =>
      (dailyBudgetBytes - _globalToday).clamp(0, dailyBudgetBytes);

  /// Are we currently willing/able to serve at all (switch + budget not spent)?
  bool get available =>
      enabled ? (servingAllowed && remainingToday > 0) : true;

  /// May we serve [bytes] for [sha] to [requester] right now? [manifest] true for
  /// a GET_MANIFEST (subject to the refetch window).
  bool canServe(String requester, Uint8List sha, int bytes,
      {bool manifest = false}) {
    _rollDay();
    if (!enabled) return true;

    // Someone we know, asking for something we kept for them: unmetered. Not
    // even the serving switch stops it — "don't serve strangers on cellular"
    // was never meant to mean "don't answer my own other phone".
    if (_levelOf(requester) == Requester.trusted) return true;

    if (decided?.call(sha, bytes) case final d?) return d;
    if (!servingAllowed) return false;
    if (onPurpose?.call(sha) ?? false) return true;
    if (_strangerToday + bytes > strangerDailyBudgetBytes) return false;
    if (_globalToday + bytes > dailyBudgetBytes) return false;
    if ((_perReqToday[requester] ?? 0) + bytes > perRequesterBytes) return false;
    if (manifest) {
      final last = _lastManifestMs['$requester|${_hex(sha)}'];
      if (last != null &&
          _now() - last < manifestRefetchWindow.inMilliseconds) {
        return false;
      }
    }
    return true;
  }

  /// Account for bytes actually committed to a requester.
  void record(String requester, Uint8List sha, int bytes,
      {bool manifest = false}) {
    _rollDay();

    // Lifetime totals FIRST, and outside the `enabled` gate: an always-on
    // archiver runs with limiting off, and it is exactly the node whose owner
    // wants to see what it gave away. record() is called once per file served
    // (a chunked download is one call, not forty), so this counts requests, not
    // packets.
    bytesServedTotal += bytes;
    requestsServedTotal++;

    if (!enabled || (onPurpose?.call(sha) ?? false)) return;
    _globalToday += bytes;
    if (_levelOf(requester) == Requester.stranger) _strangerToday += bytes;
    _perReqToday[requester] = (_perReqToday[requester] ?? 0) + bytes;
    if (manifest) _lastManifestMs['$requester|${_hex(sha)}'] = _now();
  }

  Map<String, dynamic> status() => {
        'enabled': enabled,
        'servingAllowed': servingAllowed,
        'dailyBudget': dailyBudgetBytes,
        'servedToday': _globalToday,
        'remaining': remainingToday,
        'strangerBudget': strangerDailyBudgetBytes,
        'strangerServedToday': _strangerToday,
        'requesters': _perReqToday.length,
      };

  void _rollDay() {
    final d = _now() ~/ 86400000;
    if (d != _day) {
      _day = d;
      _globalToday = 0;
      _strangerToday = 0;
      _perReqToday.clear();
      // Drop manifest marks older than the window (cheap opportunistic prune).
      final cutoff = _now() - manifestRefetchWindow.inMilliseconds;
      _lastManifestMs.removeWhere((_, ms) => ms < cutoff);
    }
  }

  int _now() => DateTime.now().millisecondsSinceEpoch;

  static String _hex(Uint8List b) =>
      b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();
}
