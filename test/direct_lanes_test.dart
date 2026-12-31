// Direct lanes (lib/src/services/reticulum/direct_lanes.dart): the signal,
// a lane between two devices over real sockets, and a download that starts
// through a hub and moves onto the lane.
import 'dart:async';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:reticulum/reticulum.dart';
import 'package:test/test.dart';

/// A wire between two transports: what one sends the other hears.
class _Wire implements RnsInterface {
  @override
  bool get client => false;
  _Wire(this.label);
  @override
  final String label;
  late void Function(Uint8List raw) far;
  int bytes = 0;
  final List<Uint8List> _way = [];
  bool _going = false;
  @override
  void send(Uint8List raw) {
    bytes += raw.length;
    _way.add(raw);
    if (!_going) unawaited(_go());
  }

  /// About 1 MB/s, as a hub gives.
  Future<void> _go() async {
    _going = true;
    while (_way.isNotEmpty) {
      final n = _way.length < 16 ? _way.length : 16;
      final some = _way.sublist(0, n);
      _way.removeRange(0, n);
      some.forEach(far);
      await Future<void>.delayed(const Duration(milliseconds: 7));
    }
    _going = false;
  }

  @override
  int get speedRank => 2;
  @override
  int get hardwareMtu => kRnsMtu;
  @override
  bool get announceOnly => false;
  @override
  bool get edge => false;
  @override
  bool get uplink => false;
  @override
  bool get quiet => false;
}

class _Whole implements FileSource, RangedFileSource {
  _Whole(this.file);
  final Uint8List file;
  @override
  Uint8List? read(Uint8List fileHash) => file;
  @override
  Uint8List? readRange(Uint8List fileHash, int offset, int length) =>
      Uint8List.sublistView(
          file, offset, (offset + length).clamp(0, file.length));
  @override
  PieceMask? pieceMask(Uint8List fileHash, int pieceSize) =>
      PieceMask.full(file.length, pieceSize);
}

/// The lanes of a device whose first [lost] questions never got here.
class _Deaf implements DirectLanes {
  _Deaf(this.of, this.lost);
  final DirectLanes of;
  int lost, asked = 0;
  @override
  Future<Uint8List?> answer(String id, Uint8List offer) => asked++ < lost
      ? Completer<Uint8List?>().future
      : of.answer(id, offer);
  @override
  Future<Uint8List?> offer(String id) => of.offer(id);
  @override
  Future<bool> accept(String id, Uint8List answer) => of.accept(id, answer);
  @override
  int get open => of.open;
  @override
  void drop(String label) => of.drop(label);
  @override
  void close() => of.close();
}

/// One device: a transport, a file node and its lanes, as the host wires them.
class _Device {
  _Device(this.id, FileSource source, {int lost = 0}) {
    lanes = DirectLanes.create(DirectLaneEvents(
      onUp: (lane, offered) async {
        t.addInterface(lane);
        if (offered) return;
        lane.send((await RnsAnnounceBuilder.build(id, kFilesApp, kFilesAspects))
            .pack());
      },
      onDown: (lane) {
        t.removeInterface(lane);
        node.directClosed(lane.label);
      },
      onPacket: hear,
    ), log: (m) => print('${DateTime.now().toIso8601String().substring(14, 23)} $m'))!;
    if (lost > 0) lanes = _Deaf(lanes, lost);
    node = FileTransferNode(
      identity: id,
      source: source,
      send: t.sendLinkAware,
      hasPathForDest: t.hasPath,
      nextHopForDest: (h) => t.pathFor(h)?.nextHop,
      nextHopMtuForDest: t.nextHopInterfaceHwMtu,
      pathFailed: t.pathFailed,
      log: (m) => print('${DateTime.now().toIso8601String().substring(14, 23)} $m'),
    )..direct = FileDirect(
        lanes: lanes,
        worth: (h) => (t.pathFor(h)?.hops ?? 0) > 1,
        laneOf: (h) {
          final via = t.pathFor(h)?.via ?? '';
          return via.startsWith(DirectLanes.labelOf('')) ? via : null;
        },
        arrived: (h, label) async {
          for (var i = 0; i < 50 && t.pathFor(h)?.via != label; i++) {
            await Future<void>.delayed(const Duration(milliseconds: 20));
          }
          return t.pathFor(h)?.via == label;
        });
  }

  final RnsIdentity id;
  final RnsTransport t = RnsTransport();
  late DirectLanes lanes;
  late final FileTransferNode node;

  Future<void> hear(Uint8List raw, String via) async {
    final p = RnsPacket.parse(raw)!;
    if (p.packetType == RnsPacketType.linkRequest) {
      t.noteLinkIface(RnsLink.linkIdFromRequest(p), via);
    }
    if (p.destType == RnsDestType.link) t.noteLinkIface(p.destHash, via);
    if (await node.handlePacket(p, arrivalHwMtu: t.hwMtuForVia(via))) return;
    await t.ingest(p, via);
  }
}

void main() {
  test('the signal is small, and what is cut short or not one is refused', () {
    final s = DirectSignal(
        'a1b2',
        'c3d4e5f6a7b8c9d0e1f2a3',
        Uint8List.fromList(List.generate(32, (i) => i)),
        [
          for (var i = 0; i < 20; i++)
            DirectCandidate(Uint8List(i.isEven ? 4 : 16)..[0] = i + 1, 40000 + i,
                outside: i < 2)
        ]);
    final b = s.encode();
    expect(b.length, lessThan(kRnsMtu - 100));
    final back = DirectSignal.decode(b)!;
    expect(back.ufrag, 'a1b2');
    expect(back.pwd, s.pwd);
    expect(back.fingerprint, s.fingerprint);
    expect(back.candidates.length, DirectSignal.mostCandidates);
    expect(back.candidates[1].outside, isTrue);
    expect(back.candidates[1].port, 40001);
    expect(back.candidates[1].address.length, 16);
    for (var n = 0; n < 62; n++) {
      expect(DirectSignal.decode(Uint8List.sublistView(b, 0, n)), isNull);
    }
    expect(DirectSignal.decode(Uint8List.fromList([2, ...b.skip(1)])), isNull);
    // A line break in a word would be a line of its own in the SDP.
    final bad = Uint8List.fromList(b)..[3] = 10;
    expect(DirectSignal.decode(bad), isNull);
  });

  test('a lane carries what its two ends say, and nothing of others', () async {
    final id = await RnsIdentity.generate();
    final own = RnsPacket.parse(
        (await RnsAnnounceBuilder.build(id, kFilesApp, kFilesAspects)).pack())!;
    expect(directLaneCarries(own), isTrue);
    final passedOn = RnsPacket.parse(own.pack()..[1] = 3)!;
    expect(passedOn.hops, 3);
    expect(directLaneCarries(passedOn), isFalse);
  });

  test('an address the system refuses to send to does not end the others',
      () async {
    // The system says no at once to a broadcast from a socket that may not,
    // as it does where there is no route or a firewall is in the way.
    Uint8List with_(Uint8List signal,
        List<DirectCandidate> Function(List<DirectCandidate>) f) {
      final s = DirectSignal.decode(signal)!;
      return DirectSignal(s.ufrag, s.pwd, s.fingerprint, f(s.candidates))
          .encode();
    }

    Uint8List refused(Uint8List signal) => with_(signal, (_) => [
          for (final port in [9, 10])
            DirectCandidate(Uint8List.fromList([255, 255, 255, 255]), port),
        ]);
    // The sockets of IPv6 were refused nothing.
    Uint8List v4(Uint8List signal) => with_(
        signal, (cs) => [for (final c in cs) if (c.address.length == 4) c]);

    final heard = Completer<Uint8List>();
    final id = await RnsIdentity.generate();
    final raw =
        (await RnsAnnounceBuilder.build(id, kFilesApp, kFilesAspects)).pack();
    DirectLanes side(void Function(RnsInterface) up) =>
        DirectLanes.create(DirectLaneEvents(
            onUp: (l, _) => up(l),
            onDown: (_) {},
            onPacket: (raw, _) {
              if (!heard.isCompleted) heard.complete(raw);
            }), log: print)!;
    final a = side((l) => l.send(raw)), b = side((_) {});
    addTearDown(a.close);
    addTearDown(b.close);
    final answer = v4((await b.answer('x1', refused((await a.offer('x1'))!)))!);
    // As between two homes: b was refused before anything of a reaches it.
    await Future<void>.delayed(const Duration(milliseconds: 500));
    expect(await a.accept('x1', answer), isTrue);
    expect(await heard.future.timeout(const Duration(seconds: 5)), raw);
  }, timeout: const Timeout(Duration(seconds: 60)));

  /// A file fetched through a hub and a lane, which closes under it; the
  /// first [lost] offers of a lane are never answered.
  Future<void> moves({int lost = 0}) async {
    final file = Uint8List(12 << 20);
    for (var i = 0, x = 7; i < file.length; i++) {
      x = (1103515245 * x + 12345) & 0x7fffffff;
      file[i] = x >> 16;
    }
    const pieceSize = 1 << 18;
    final a = _Device(await RnsIdentity.generate(), const EmptyFileSource());
    final b = _Device(await RnsIdentity.generate(), _Whole(file), lost: lost);
    addTearDown(a.lanes.close);
    addTearDown(b.lanes.close);
    final hub = RnsTransport()..transportId = (await RnsIdentity.generate()).hash;
    final wires = <_Wire>[];
    for (final d in [a, b]) {
      final up = _Wire('hub'), down = _Wire('client${wires.length}');
      up.far = (raw) => hub.ingest(RnsPacket.parse(raw)!, down.label);
      down.far = (raw) => d.hear(raw, 'hub');
      d.t.addInterface(up);
      hub.addInterface(down);
      wires.addAll([up, down]);
    }
    b.t.sendOnAll((await RnsAnnounceBuilder.build(b.id, kFilesApp, kFilesAspects))
        .pack());
    final dest = b.node.filesDestHash;
    for (var i = 0; i < 100 && !a.t.hasPath(dest); i++) {
      await Future<void>.delayed(const Duration(milliseconds: 20));
    }
    expect(a.t.pathFor(dest)!.hops, 2);

    final hashes = BytesBuilder();
    for (var o = 0; o < file.length; o += pieceSize) {
      hashes.add(crypto.sha256
          .convert(Uint8List.sublistView(file, o, o + pieceSize))
          .bytes);
    }
    final got = Uint8List(file.length);
    var pieces = 0, onLane = 0;
    late final PieceSwarm swarm;
    swarm = a.node.pieceSwarm(
        fileHash: Uint8List.fromList(crypto.sha256.convert(file).bytes),
        size: file.length,
        pieceSize: pieceSize,
        hashes: hashes.toBytes(),
        accept: (i, bytes) async {
          got.setAll(i * pieceSize, bytes);
          pieces++;
          final via = a.t.pathFor(dest)?.via ?? '';
          if (via.startsWith(DirectLanes.labelOf(''))) onLane++;
          // Cut with the download on it: the rest comes through the hub.
          if (onLane == 12) b.lanes.close();
        });
    swarm.add([SwarmSource(RnsIdentity.fromPublicKey(b.id.getPublicKey()))]);
    // The path the lane gave is forgotten when it closes; a hub answers the
    // question for another, here the holder says it again.
    final again = Timer.periodic(const Duration(seconds: 1), (_) async {
      if (a.t.hasPath(dest)) return;
      b.t.sendOnAll(
          (await RnsAnnounceBuilder.build(b.id, kFilesApp, kFilesAspects)).pack());
    });
    addTearDown(again.cancel);
    expect(await swarm.run(patience: const Duration(seconds: 5)), isTrue);
    expect(got, file);
    expect(onLane, greaterThanOrEqualTo(12), reason: 'moved onto the lane');
    expect(pieces - onLane, greaterThan(0), reason: 'and began on the hub');
    expect(a.lanes.open, 0);
    expect(wires[1].bytes, lessThan(file.length), reason: 'the hub was spared');
    if (lost > 0) expect((b.lanes as _Deaf).asked, lost + 1);
  }

  test('a download starts through the hub, goes on over the direct lane, and '
      'is whole when the lane closes under it', moves,
      timeout: const Timeout(Duration(minutes: 2)));

  test('an offer nobody answered is made once more', () async {
    final was = (DirectLanes.upWithin, FileTransferNode.directUnheard);
    DirectLanes.upWithin = const Duration(seconds: 1);
    FileTransferNode.directUnheard = const Duration(milliseconds: 500);
    addTearDown(() {
      DirectLanes.upWithin = was.$1;
      FileTransferNode.directUnheard = was.$2;
    });
    await moves(lost: 1);
  }, timeout: const Timeout(Duration(minutes: 2)));
}
