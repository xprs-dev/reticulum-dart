/// A statement that reads a whole table fails the test it runs in.
///
/// The fault this exists for: a `DELETE ... WHERE sha256 LIKE 'up:%'` on the
/// media store read every piece of every file to delete nothing. With three
/// test files it took no time; on a phone with years of media it held the
/// isolate that draws until the app stopped answering (2026-12-23). No review
/// and no spelling rule sees that, so zx says when a statement read a whole
/// table to its end ([ZxScanWatch]) and, where assertions are on (tests and
/// debug runs, never a release), a statement not in [known] is an error:
/// printed, and thrown outside the statement so the test fails even when the
/// store swallows its own exceptions.
///
/// Fix the statement (a key, a key range, an index, a LIMIT). Only a read
/// that must see every row, on a table that stays small or on a worker, is
/// added to [known], with its reason beside it.
library;

import 'dart:async';

import 'package:zx/zxdb.dart' show ZxScanWatch;

abstract final class ScanGuard {
  /// Whole-table reads accepted as they are, by [keyOf]. Each layer adds
  /// its own before its stores open.
  static final Set<String> known = {
    // This library's own stores, as found on 2026-12-23: not judged right,
    // only known. The list gets shorter, never longer.
    r"media | SELECT COALESCE(parent,'') p, COALESCE(folder,'') f, COUNT(*) c FROM media GROUP BY p, f ORDER BY p, f",
    r"media | SELECT COUNT(*) AS n, COALESCE(SUM(size),N) AS b, SUM(shot) AS s FROM media",
    r"media | SELECT sha256 FROM media WHERE COALESCE(parent,'')=? AND COALESCE(folder,'')=? ORDER BY last_seen DESC LIMIT ? OFFSET ?",
    r"media | SELECT sha256 FROM media WHERE last_seen < ? UNION SELECT sha256 FROM (SELECT sha256 FROM media ORDER BY last_seen DESC LIMIT N OFFSET ?)",
    r"reactions | SELECT * FROM reactions ORDER BY created_at DESC",
    r"reactions | SELECT COUNT(*) as cnt FROM reactions",
    r"reactions | SELECT N FROM reactions WHERE npub = ? LIMIT N",
  };

  /// What was reported in this isolate, by key (for tests of the guard).
  static final Set<String> reported = {};

  /// Told of a statement not in [known], in place of the error.
  static void Function(String key, int rows)? onUnknown;

  static bool _on = false;

  /// Starts watching, where assertions are on. Called by the openers.
  static void install() {
    assert(() {
      if (!_on) {
        _on = true;
        ZxScanWatch.onFullScan = _told;
      }
      return true;
    }());
  }

  /// A table and its statement as one line: spaces collapsed, numbers and
  /// runs of placeholders made one, so a statement built with a varying
  /// count of values is one entry.
  static String keyOf(String table, String sql) {
    var s = sql.replaceAll(RegExp(r'\s+'), ' ').trim();
    s = s.replaceAll(RegExp(r'\?(\s*,\s*\?)+'), '?');
    s = s.replaceAll(RegExp(r'\b\d+\b'), 'N');
    if (s.length > 160) s = s.substring(0, 160);
    return '$table | $s';
  }

  static void _told(String table, int rows, String sql) {
    // One row or none: the planner reads a table that small whole, key or
    // no key.
    if (rows < 2) return;
    final key = keyOf(table, sql);
    if (known.contains(key) || !reported.add(key)) return;
    final f = onUnknown;
    if (f != null) return f(key, rows);
    final msg = 'ScanGuard: a statement read the whole table ($rows rows): '
        '$key\n  Give it a key, a key range, an index or a LIMIT '
        '(reticulum-dart lib/src/util/scan_guard.dart).';
    // ignore: avoid_print
    print(msg);
    Timer.run(() => throw StateError(msg));
  }
}
