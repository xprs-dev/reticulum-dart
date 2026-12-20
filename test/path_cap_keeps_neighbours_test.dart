/*
 * The path table's cap never drops a live neighbour.
 *
 * Observed on n5 (2026-12-20): a hub hears the whole network's announces, and
 * a board on its own socket announces once an hour. Long before the next one,
 * the board was the oldest entry and the cap dropped it; a copy of its
 * announce relayed eight hops through another hub was learned instead, and
 * every link request to the board went there and was lost.
 */
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:reticulum/reticulum.dart';

final Uint8List _hubId = Uint8List.fromList(List<int>.filled(16, 0xA7));

class _Iface extends RnsInterface {
  _Iface(this._label);
  final String _label;
  @override
  String get label => _label;
  @override
  int get speedRank => 2;
  @override
  void send(Uint8List raw) {}
}

String _hex(Uint8List b) =>
    b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

RnsPacket _transported(RnsPacket p) => RnsPacket(
      headerType: RnsHeaderType.header2,
      packetType: p.packetType,
      destHash: p.destHash,
      context: p.context,
      data: p.data,
      transportId: _hubId,
      hops: p.hops + 3,
      destType: p.destType,
    );

void main() {
  late _Iface client;
  late _Iface uplink;
  late RnsTransport t;

  setUp(() {
    client = _Iface('lanhub#105');
    uplink = _Iface('tcp:far.hub:4242');
    t = RnsTransport(transportId: Uint8List(16), maxPaths: 4)
      ..addInterface(client)
      ..addInterface(uplink);
    t.priorityAnnounceNames
        .add(_hex(RnsDestination.nameHash('captest', const ['wapp'])));
  });

  Future<RnsPacket> announce() async =>
      RnsAnnounceBuilder.build(await RnsIdentity.generate(), 'captest', ['wapp']);

  Future<void> flood(int n) async {
    for (var i = 0; i < n; i++) {
      await t.ingest(_transported(await announce()), 'tcp:far.hub:4242');
    }
  }

  test('a neighbour on a live connection outlives the flood', () async {
    final board = await announce();
    await t.ingest(board, 'lanhub#105');
    await flood(10);
    expect(t.pathCount, 4, reason: 'the cap still holds');
    final p = t.pathFor(board.destHash);
    expect(p, isNotNull, reason: 'the board on its own socket is kept');
    expect(p!.via, 'lanhub#105');
    expect(p.hops, 1);
  });

  test('a neighbour whose connection closed is aged out as before', () async {
    final board = await announce();
    await t.ingest(board, 'lanhub#105');
    t.removeInterface(client);
    await flood(10);
    expect(t.pathCount, 4);
    expect(t.pathFor(board.destHash), isNull);
  });

  test('relayed paths still go oldest first', () async {
    final first = await announce();
    await t.ingest(_transported(first), 'tcp:far.hub:4242');
    await flood(4);
    expect(t.pathFor(first.destHash), isNull);
  });
}
