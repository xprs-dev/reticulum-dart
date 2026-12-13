/*
 * Requests over a Reticulum link: a server answers by path, a client sends
 * many requests over one link; small ones ride single packets, large ones a
 * Resource, in both directions.
 */
import 'dart:async';
import 'dart:typed_data';

import 'package:reticulum/reticulum.dart';
import 'package:test/test.dart';

void main() {
  for (final pyIds in [false, true]) {
    test('one link, many requests, inline and as Resources both ways'
        '${pyIds ? ', large answers under Reticulum ids' : ''}', () async {
      RnsRequestServer.pythonRequestIds = pyIds;
      addTearDown(() => RnsRequestServer.pythonRequestIds = false);
      var responses = 0;
      final station = await RnsIdentity.generate();
      final dest = RnsDestination.hash(station, 'xprs', ['wapp']);
      late RnsRequestServer server;
      late RnsRequestClient client;
      // Two ends wired straight to each other: what one sends the other gets.
      void toServer(Uint8List raw) {
        final p = RnsPacket.parse(raw);
        if (p != null) Future(() => server.handlePacket(p));
      }

      void toClient(Uint8List raw) {
        final p = RnsPacket.parse(raw);
        if (p?.context == RnsContext.response) responses++;
        if (p != null) Future(() => client.handlePacket(p));
      }

      server = RnsRequestServer(
        identity: station,
        destHash: dest,
        send: toClient,
      );
      final big = Uint8List.fromList(List.generate(20000, (i) => i * 7 & 0xff));
      server.register('/echo', (data, link) async => data);
      server.register('/big', (data, link) async => big);
      client = RnsRequestClient(
        peer: RnsIdentity.fromPublicKey(station.getPublicKey()),
        appName: 'xprs',
        aspects: const ['wapp'],
        send: toServer,
        nextHopForDest: (_) => null,
        hasPathForDest: (_) => true,
      );
      expect(await client.open(), isTrue);
      expect(await client.request('/echo', {'m': 'GET', 'p': '/api/status'}), {
        'm': 'GET',
        'p': '/api/status',
      });
      // Under Reticulum's id (the request packet's hash) and this library's
      // older one (the payload's hash): either kind of client takes its own.
      await Future<void>.delayed(Duration.zero);
      expect(responses, 2);
      final got = await client.request('/big', null);
      expect(got, isA<List<int>>());
      expect(Uint8List.fromList(got as List<int>), big);
      // A request too large for one packet goes as a Resource too.
      final up = Uint8List.fromList(List.generate(9000, (i) => i & 0xff));
      final echoed = await client.request('/echo', up);
      expect(Uint8List.fromList(echoed as List<int>), up);
      expect(
        await client.request(
          '/nothing',
          null,
          timeout: const Duration(seconds: 2),
        ),
        isNull,
      );
      expect(server.openLinks, 1);
    });
  }

  test('a lost answer ends after the silence limit, a large one still arrives',
      () async {
    final station = await RnsIdentity.generate();
    final dest = RnsDestination.hash(station, 'xprs', ['wapp']);
    late RnsRequestServer server;
    late RnsRequestClient client;
    server = RnsRequestServer(identity: station, destHash: dest, send: (raw) {
      final p = RnsPacket.parse(raw);
      if (p != null) Future(() => client.handlePacket(p));
    });
    final big = Uint8List.fromList(List.generate(60000, (i) => i * 3 & 0xff));
    // The answer that is lost: the station never sends it.
    server.register('/lost', (data, link) => Completer<Object?>().future);
    server.register('/big', (data, link) async => big);
    client = RnsRequestClient(
      peer: RnsIdentity.fromPublicKey(station.getPublicKey()),
      appName: 'xprs',
      aspects: const ['wapp'],
      send: (raw) {
        final p = RnsPacket.parse(raw);
        if (p != null) Future(() => server.handlePacket(p));
      },
      nextHopForDest: (_) => null,
      hasPathForDest: (_) => true,
    );
    expect(await client.open(), isTrue);
    const quiet = Duration(milliseconds: 300);
    final t = Stopwatch()..start();
    expect(
        await client.request('/lost', null,
            timeout: const Duration(seconds: 30), quiet: quiet),
        isNull);
    // Between one and two silences, not the 30 s ceiling.
    expect(t.elapsedMilliseconds, lessThan(2000));
    final got = await client.request('/big', null,
        timeout: const Duration(seconds: 30), quiet: quiet);
    expect(Uint8List.fromList(got as List<int>), big);
  });

  test('a link request heard twice at once (the LAN and a hub) is one link '
      'whose frames still decrypt', () async {
    final station = await RnsIdentity.generate();
    final dest = RnsDestination.hash(station, 'xprs', ['wapp']);
    late RnsRequestServer server;
    late RnsRequestClient client;
    final proofs = <String>[];
    void toServer(Uint8List raw) {
      final p = RnsPacket.parse(raw);
      if (p == null) return;
      // Both copies are handed over before either handshake is done.
      if (p.packetType == RnsPacketType.linkRequest) server.handlePacket(p);
      Future(() => server.handlePacket(p));
    }

    void toClient(Uint8List raw) {
      final p = RnsPacket.parse(raw);
      if (p == null) return;
      if (p.packetType == RnsPacketType.proof) {
        proofs.add(raw.map((b) => b.toRadixString(16)).join());
      }
      Future(() => client.handlePacket(p));
    }

    server = RnsRequestServer(identity: station, destHash: dest, send: toClient);
    server.register('/echo', (data, link) async => data);
    client = RnsRequestClient(
      peer: RnsIdentity.fromPublicKey(station.getPublicKey()),
      appName: 'xprs',
      aspects: const ['wapp'],
      send: toServer,
      nextHopForDest: (_) => null,
      hasPathForDest: (_) => true,
    );
    expect(await client.open(), isTrue);
    expect(await client.request('/echo', {'m': 'GET'}), {'m': 'GET'});
    expect(server.openLinks, 1);
    expect(proofs.toSet().length, 1, reason: 'both copies answered with one proof');
  });
}
