// ScanGuard: a statement that reads a whole table fails the test it runs in.
import 'dart:async';
import 'dart:io';

import 'package:reticulum/reticulum.dart';
import 'package:test/test.dart';

void main() {
  late Directory tmp;
  late ZxSqlDb db;
  setUp(() {
    tmp = Directory.systemTemp.createTempSync('scanguard');
    db = openDb('${tmp.path}/a.zx'); // the opener starts the guard
    db.execute('CREATE TABLE piece (k TEXT PRIMARY KEY, v TEXT)');
    for (var i = 0; i < 6; i++) {
      db.execute('INSERT INTO piece (k, v) VALUES (?, ?)', ['k$i', 'v$i']);
    }
    ScanGuard.reported.clear();
  });
  tearDown(() {
    ScanGuard.onUnknown = null;
    db.dispose();
    tmp.deleteSync(recursive: true);
  });

  test('a keyed read and a key range pass; LIKE on the key does not', () {
    final told = <String>[];
    ScanGuard.onUnknown = (key, rows) => told.add('$rows $key');
    db.select('SELECT v FROM piece WHERE k = ?', ['k3']);
    db.execute("DELETE FROM piece WHERE k >= 'up:' AND k < 'up;'");
    expect(told, isEmpty);
    // The statement that froze a phone, on a table of this shape.
    db.execute("DELETE FROM piece WHERE k LIKE 'up:%'");
    expect(told, ["6 piece | DELETE FROM piece WHERE k LIKE 'up:%'"]);
  });

  test('a statement is one entry whatever its numbers and how many values',
      () {
    expect(ScanGuard.keyOf('t', 'SELECT a  FROM t\n WHERE b IN (?, ?,?) LIMIT 20'),
        't | SELECT a FROM t WHERE b IN (?) LIMIT N');
  });

  test('a known statement passes', () {
    final told = <String>[];
    ScanGuard.onUnknown = (key, rows) => told.add(key);
    const sql = 'SELECT COUNT(*) AS n FROM piece';
    ScanGuard.known.add(ScanGuard.keyOf('piece', sql));
    db.select(sql);
    expect(told, isEmpty);
    ScanGuard.known.remove(ScanGuard.keyOf('piece', sql));
  });

  test('unknown and nobody told: an error outside the statement, so a store '
      'that swallows its own exceptions still fails its test', () async {
    final errors = <Object>[];
    await runZonedGuarded(() async {
      try {
        db.select("SELECT k FROM piece WHERE v = 'v2'");
      } catch (_) {
        fail('the statement itself is not broken');
      }
      await Future<void>.delayed(const Duration(milliseconds: 20));
    }, (e, _) => errors.add(e));
    expect(errors, hasLength(1));
    expect('${errors.single}', contains('read the whole table (6 rows)'));
  });
}
