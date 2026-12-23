/*
 * A priority overlay announce must never be shed for want of a verify token.
 *
 * An XPRS 1:1 over Reticulum rides an announce of the sender's `xprs/wapp`
 * destination, which always carries fresh app_data and so always needs a real
 * Ed25519 verify. On a busy node (a phone that became a transport node and hears
 * the whole hub firehose) the GENERAL verify budget is spent on foreign churn,
 * and the 1:1 announce was silently dropped — the measured cause of intermittent
 * phone→phone delivery. Priority announces now draw from a SEPARATE budget, so
 * foreign load can no longer starve them. It stays a budget, not a blanket
 * exemption, because the priority test matches a public, spoofable name_hash.
 */
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:reticulum/reticulum.dart';

String _hex(Uint8List b) =>
    b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

Future<RnsPacket> _announce(RnsIdentity id, String app, List<String> aspects,
    {Uint8List? appData, int hops = 1, int? context}) async {
  final p = await RnsAnnounceBuilder.build(id, app, aspects, appData: appData);
  final raw = p.pack();
  raw[1] = hops; // 0: from the peer itself, on its own connection
  final q = RnsPacket.parse(raw)!;
  return context == null
      ? q
      : RnsPacket(
          destHash: q.destHash,
          data: q.data,
          packetType: q.packetType,
          destType: q.destType,
          headerType: q.headerType,
          transportType: q.transportType,
          context: context,
          hops: hops);
}

void main() {
  test('a priority overlay announce is verified even when the foreign verify '
      'budget is spent', () async {
    final t = RnsTransport();
    // The host registers the overlay's name_hash as priority (rns_service.dart).
    const app = 'xprs';
    const aspects = ['wapp'];
    t.priorityAnnounceNames.add(_hex(RnsDestination.nameHash(app, aspects)));

    // Spend the GENERAL verify budget: prime one foreign dest, then re-announce
    // it with churned app_data. Each churn misses the trust fast-path and draws
    // a real verify token; a known-dest re-announce skips the new-destination
    // flood budget, so this exercises the verify ceiling directly.
    final foreign = await RnsIdentity.generate();
    await t.ingest(await _announce(foreign, 'foreignapp', const ['peer']), 'tcp:hub');
    for (var i = 0; i < 16; i++) {
      final ad = Uint8List.fromList([i, i, i, i]);
      await t.ingest(
          await _announce(foreign, 'foreignapp', const ['peer'], appData: ad),
          'tcp:hub');
    }
    expect(t.verifyBudgetShed, greaterThan(0),
        reason: 'the foreign churn exhausts the general verify budget');

    // Now a priority overlay announce (a fresh sender, as an inbound 1:1 would
    // be) must STILL verify — it has its own budget — and must NOT be shed.
    final sender = await RnsIdentity.generate();
    final got = await t.ingest(await _announce(sender, app, aspects), 'tcp:hub');
    expect(got, isNotNull,
        reason: 'priority announce has its own verify budget');
    expect(t.priVerifyBudgetShed, 0,
        reason: 'no priority announce was shed by a foreign flood');
  });

  test('a forged-priority flood is still bounded (own budget, not unlimited)',
      () async {
    final t = RnsTransport();
    const app = 'xprs';
    const aspects = ['wapp'];
    t.priorityAnnounceNames.add(_hex(RnsDestination.nameHash(app, aspects)));

    // The priority name_hash is public; an attacker can forge announces bearing
    // it. Its own budget must cap the crypto they can force: after the priority
    // window fills, further priority announces are shed too.
    var shedSeen = false;
    for (var i = 0; i < 24 && !shedSeen; i++) {
      final forger = await RnsIdentity.generate();
      await t.ingest(await _announce(forger, app, aspects), 'tcp:hub');
      shedSeen = t.priVerifyBudgetShed > 0;
    }
    expect(shedSeen, isTrue,
        reason: 'the priority budget bounds a forged-name_hash flood');
  });

  group('the overlay budget is spent by a crowd', () {
    const app = 'xprs';
    late RnsTransport t;
    setUp(() async {
      t = RnsTransport()
        ..priorityAnnounceNames
            .add(_hex(RnsDestination.nameHash(app, const ['wapp'])));
      for (var i = 0; i < 12; i++) {
        await t.ingest(
            await _announce(await RnsIdentity.generate(), app, const ['wapp']),
            'tcp:hub');
      }
      expect(t.priVerifyBudgetShed, greaterThan(0));
    });

    test('a client that says on its own connection where it is, is heard',
        () async {
      final back = await RnsIdentity.generate();
      final got = await t.ingest(
          await _announce(back, app, const ['wapp'], hops: 0), 'lanhub#50');
      expect(got, isNotNull);
      expect(t.pathFor(got!.destHash)!.via, 'lanhub#50');
    });

    test('so is the answer to a path request of ours, and no other', () async {
      final asked = await RnsIdentity.generate();
      final other = await RnsIdentity.generate();
      t.addInterface(_Quiet());
      RnsStamps.stampPathRequests = false;
      addTearDown(() => RnsStamps.stampPathRequests = true);
      t.requestPath(RnsDestination.hash(asked, app, const ['wapp']));
      Future<RnsAnnounce?> answer(RnsIdentity id) async => t.ingest(
          await _announce(id, app, const ['wapp'],
              hops: 3, context: RnsContext.pathResponse),
          'tcp:hub');
      expect(await answer(other), isNull);
      expect(await answer(asked), isNotNull);
    });

    test('one connection lying about its hops spends only its own', () async {
      var heard = 0;
      for (var i = 0; i < 40; i++) {
        final a = await t.ingest(
            await _announce(await RnsIdentity.generate(), app, const ['wapp'],
                hops: 0),
            'lanhub#1');
        if (a != null) heard++;
      }
      expect(heard, lessThan(40));
      expect(
          await t.ingest(
              await _announce(await RnsIdentity.generate(), app, const ['wapp'],
                  hops: 0),
              'lanhub#2'),
          isNotNull);
    });
  });
}

class _Quiet extends RnsInterface {
  @override
  String get label => 'out';
  @override
  void send(Uint8List raw) {}
}
