// The scheduler of a torrent download ([PieceSwarm]) with made-up sources:
// lost links, sources that join late, sources that are downloading too, the
// good ones before the costly ones, and pieces in order for playing.
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:reticulum/reticulum.dart';
import 'package:test/test.dart';

const ps = 1000;

class _File {
  _File(int pieces) : bytes = Uint8List(pieces * ps - 300) {
    final r = Random(4);
    for (var i = 0; i < bytes.length; i++) {
      bytes[i] = r.nextInt(256);
    }
    final b = BytesBuilder();
    for (var o = 0; o < bytes.length; o += ps) {
      b.add(crypto.sha256
          .convert(bytes.sublist(o, min(o + ps, bytes.length)))
          .bytes);
    }
    hashes = b.toBytes();
  }
  final Uint8List bytes;
  late final Uint8List hashes;
  int get count => hashes.length ~/ 32;
}

/// One holder: which pieces it has, and how it behaves.
class _Holder {
  _Holder(this.file, {Set<int>? has})
      : has = has ?? {for (var i = 0; i < file.count; i++) i};
  final _File file;
  final Set<int> has;
  int opened = 0;
  final List<int> asked = [];
  int busy = 0, most = 0;

  /// Links die after this many pieces.
  int? dropAfter;
  bool down = false;
  bool lies = false;
  bool direct = false;

  /// How long a piece takes.
  Duration takes = const Duration(milliseconds: 1);
}

class _Peer implements SwarmPeer {
  _Peer(this.h) {
    _say();
  }
  final _Holder h;
  int _given = 0;
  @override
  PieceMask? mask;
  @override
  bool dead = false;
  @override
  bool get direct => h.direct;
  void _say() {
    mask = PieceMask.empty(h.file.bytes.length, ps);
    for (final i in h.has) {
      mask!.set(i);
    }
  }

  @override
  Future<Uint8List?> range(int offset, int length) async {
    final piece = offset ~/ ps;
    h.asked.add(piece);
    h.most = max(h.most, ++h.busy);
    await Future<void>.delayed(h.takes);
    h.busy--;
    if (h.down || (h.dropAfter != null && _given >= h.dropAfter!)) {
      dead = true;
      return null;
    }
    _given++;
    if (!h.has.contains(piece)) return null;
    final b = Uint8List.fromList(
        h.file.bytes.sublist(offset, offset + length));
    if (h.lies) b[0] ^= 1;
    return b;
  }

  @override
  Future<void> refresh() async => _say();
  @override
  void close() => dead = true;
}

void main() {
  late List<RnsIdentity> ids;
  setUpAll(() async {
    ids = [for (var i = 0; i < 4; i++) await RnsIdentity.generate()];
  });
  setUp(() {
    PieceSwarm.reopenFirst = const Duration(milliseconds: 5);
    PieceSwarm.haveEvery = const Duration(milliseconds: 20);
  });

  (PieceSwarm, Uint8List, List<int>) swarm(_File f, List<_Holder> holders,
      {PieceOrder order = PieceOrder.any, int head = 0, int maxPeers = 8, int perSource = 1}) {
    final out = Uint8List(f.bytes.length);
    final got = <int>[];
    final s = PieceSwarm(
        size: f.bytes.length,
        pieceSize: ps,
        hashes: f.hashes,
        order: order,
        head: head,
        maxPeers: maxPeers,
        perSource: perSource,
        random: Random(1),
        open: (src) async {
          final h = holders[ids.indexWhere(
              (i) => i.hexHash == src.identity.hexHash)];
          h.opened++;
          return h.down ? null : _Peer(h);
        },
        accept: (i, b) async {
          got.add(i);
          out.setRange(i * ps, i * ps + b.length, b);
        });
    return (s, out, got);
  }

  test('two sources share the work, each piece once', () async {
    final f = _File(40);
    final a = _Holder(f), b = _Holder(f);
    final (s, out, got) = swarm(f, [a, b]);
    s.add([SwarmSource(ids[0]), SwarmSource(ids[1])]);
    expect(await s.run(), isTrue);
    expect(out, f.bytes);
    expect(got.toSet(), hasLength(40));
    expect(got, hasLength(40));
    expect(min(a.asked.length, b.asked.length), greaterThan(10));
    expect(a.asked.length + b.asked.length, lessThan(44),
        reason: 'only the last ones are asked twice');
  });

  test('a source works on two pieces at a time, and is still one source',
      () async {
    final f = _File(40);
    final a = _Holder(f), b = _Holder(f);
    final (s, out, got) = swarm(f, [a, b], perSource: 2);
    s.add([SwarmSource(ids[0]), SwarmSource(ids[1])]);
    expect(await s.run(), isTrue);
    expect(out, f.bytes);
    expect(got, hasLength(40));
    expect((a.most, b.most), (2, 2));
    expect((a.opened, b.opened), (2, 2));
    expect(s.sources, hasLength(2));
    expect(s.sources.fold(0, (n, x) => n + x.bytes), f.bytes.length);
    // Never twice of one source, not even at the end.
    expect(a.asked.toSet().length, a.asked.length);

    // One that is gone ends it all the same, and one that lies is out whole.
    final gone = _Holder(f)..down = true;
    final (none, _, _) = swarm(f, [gone], perSource: 2);
    none.add([SwarmSource(ids[0])]);
    expect(await none.run(), isFalse);
    expect(gone.opened, PieceSwarm.maxFails);
    final liar = _Holder(f)..lies = true;
    final (lied, _, _) = swarm(f, [liar], perSource: 2);
    lied.add([SwarmSource(ids[0])]);
    expect(await lied.run(), isFalse);
    expect(liar.asked.length, lessThanOrEqualTo(3));
  });

  test('a link that is lost again and again is opened again', () async {
    final f = _File(30);
    final a = _Holder(f)..dropAfter = 7;
    final (s, out, _) = swarm(f, [a]);
    s.add([SwarmSource(ids[0])]);
    expect(await s.run(), isTrue);
    expect(out, f.bytes);
    expect(a.opened, greaterThan(3));
  });

  test('a source that is gone for good ends it; one that joins late goes on',
      () async {
    final f = _File(30);
    final gone = _Holder(f)..down = true;
    final (alone, _, _) = swarm(f, [gone]);
    alone.add([SwarmSource(ids[0])]);
    expect(await alone.run(), isFalse);
    expect(gone.opened, PieceSwarm.maxFails);

    final late = _Holder(f);
    final (s, out, _) = swarm(f, [_Holder(f)..down = true, late]);
    s.add([SwarmSource(ids[0])]);
    final done = s.run(patience: const Duration(seconds: 5));
    await Future<void>.delayed(const Duration(milliseconds: 400));
    s.add([SwarmSource(ids[1])]);
    expect(await done, isTrue);
    expect(out, f.bytes);
  });

  test('who is still downloading is asked again for what it has by then',
      () async {
    final f = _File(12);
    final a = _Holder(f, has: {0, 1, 2});
    final (s, out, _) = swarm(f, [a]);
    s.add([SwarmSource(ids[0])]);
    final done = s.run();
    for (var i = 3; i < 12; i++) {
      await Future<void>.delayed(const Duration(milliseconds: 15));
      a.has.add(i);
    }
    expect(await done, isTrue);
    expect(out, f.bytes);
    expect(a.opened, 1, reason: 'the same link all along');
  });

  test('more holders than places: each gets a try, the slow ones leave',
      () async {
    PieceSwarm.trial = const Duration(milliseconds: 40);
    addTearDown(() => PieceSwarm.trial = const Duration(seconds: 6));
    final f = _File(400);
    final slow = _Holder(f)..takes = const Duration(milliseconds: 25);
    final slower = _Holder(f)..takes = const Duration(milliseconds: 50);
    final quick = _Holder(f)..takes = const Duration(milliseconds: 2);
    final direct = _Holder(f)
      ..takes = const Duration(milliseconds: 2)
      ..direct = true;
    final (s, out, got) =
        swarm(f, [slow, slower, quick, direct], maxPeers: 2, perSource: 2);
    s.add([for (final i in ids) SwarmSource(i)]);
    expect(await s.run(), isTrue);
    expect(out, f.bytes);
    expect(got, hasLength(400));
    expect(quick.asked.length, greaterThan(100));
    expect(direct.asked.length, greaterThan(100));
    expect(slow.asked.length + slower.asked.length, lessThan(100));
    final by = {for (final x in s.sources) x.identity.hexHash: x};
    expect(by[ids[3].hexHash]!.directBytes, by[ids[3].hexHash]!.bytes);
    expect(by[ids[2].hexHash]!.directBytes, 0);
  });

  test('few holders, or equal ones: nobody has to leave', () async {
    PieceSwarm.trial = const Duration(milliseconds: 20);
    addTearDown(() => PieceSwarm.trial = const Duration(seconds: 6));
    final f = _File(200);
    final all = [
      for (var i = 0; i < 4; i++)
        _Holder(f)..takes = const Duration(milliseconds: 3)
    ];
    final (s, _, _) = swarm(f, all, maxPeers: 4);
    s.add([for (final i in ids) SwarmSource(i)]);
    expect(await s.run(), isTrue);
    expect([for (final h in all) h.opened], everyElement(1));
  });

  test('a costly source gives only what no better one has', () async {
    final f = _File(30);
    final good = _Holder(f, has: {for (var i = 0; i < 25; i++) i});
    final phone = _Holder(f);
    final (s, out, _) = swarm(f, [good, phone]);
    s.add([SwarmSource(ids[1], tier: 2), SwarmSource(ids[0])]);
    expect(await s.run(), isTrue);
    expect(out, f.bytes);
    expect(phone.asked.where((i) => i < 25).length, lessThan(3),
        reason: 'at most what it was asked before the better one was open');
    expect(phone.asked.toSet(), containsAll([25, 26, 27, 28, 29]));
  });

  test('without the better one the costly one gives everything', () async {
    final f = _File(20);
    final good = _Holder(f)..dropAfter = 4;
    final phone = _Holder(f);
    final (s, out, _) = swarm(f, [good, phone]);
    s.add([SwarmSource(ids[0]), SwarmSource(ids[1], tier: 2)]);
    Future<void>.delayed(
        const Duration(milliseconds: 12), () => good.down = true);
    expect(await s.run(), isTrue);
    expect(out, f.bytes);
  });

  test('in sequence, from where the player is', () async {
    final f = _File(40);
    final (s, out, got) =
        swarm(f, [_Holder(f)], order: PieceOrder.sequential);
    s.add([SwarmSource(ids[0])]);
    final done = s.run();
    while (s.have < 10) {
      await Future<void>.delayed(const Duration(milliseconds: 1));
    }
    s.head = 30; // the person jumps ahead
    expect(await done, isTrue);
    expect(out, f.bytes);
    expect(got.take(10), [for (var i = 0; i < 10; i++) i]);
    final jump = got.indexOf(30);
    expect(jump, lessThan(14));
    expect(got.sublist(jump, jump + 10), [for (var i = 30; i < 40; i++) i]);
    expect(got.last, 29, reason: 'then what was skipped');
  });

  test('a liar is not asked again, and what is wrong is never written',
      () async {
    final f = _File(20);
    final liar = _Holder(f)..lies = true;
    final (s, out, _) = swarm(f, [liar, _Holder(f)]);
    s.add([SwarmSource(ids[0]), SwarmSource(ids[1])]);
    expect(await s.run(), isTrue);
    expect(out, f.bytes);
    expect(liar.asked, hasLength(1));
  });

  test('a map longer than one packet: a full holder needs none', () {
    final m = PieceMask(
        pieceSize: 1 << 20,
        count: 1 << 20,
        size: 1 << 40,
        bits: Uint8List(100)..[99] = 0x80);
    expect(m.has(799), isTrue);
    expect(m.has(800), isFalse, reason: 'nothing is claimed past what came');
    expect(PieceMask.full(1 << 40, 1 << 20).isComplete, isTrue);
  });
}
