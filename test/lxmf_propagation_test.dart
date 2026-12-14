/*
 * The standard LXMF propagation node (app/docs/lxmf.md section 3): stamps,
 * the announce, link identify and packet proofs, and a whole client session
 * against a router that runs a node: upload, list, fetch, purge.
 *
 * Written from the LXMF 1.x wire as lxmf_propagation.dart describes it. The
 * live check against Sideband/lxmd is the plan's step 1 bench check.
 */
import 'dart:math';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:reticulum/reticulum.dart';

Uint8List _bytes(int n, int seed) {
  final r = Random(seed);
  return Uint8List.fromList(List.generate(n, (_) => r.nextInt(256)));
}

/// An entry as a client uploads it: [dest] + an opaque body + a stamp.
Uint8List _entry(Uint8List dest, int bodyLen, int cost, int seed,
    {bool badStamp = false}) {
  final lxmfData = Uint8List.fromList([...dest, ..._bytes(bodyLen, seed)]);
  final tid = RnsCrypto.fullHash(lxmfData);
  var stamp = lxmfMakeStamp(tid, cost, rng: Random(seed));
  if (badStamp) {
    // Find a stamp that is NOT good for the cost.
    var s = 0;
    do {
      stamp = _bytes(32, seed + 1000 + s++);
    } while (lxmfStampValid(tid, stamp, cost));
  }
  return Uint8List.fromList([...lxmfData, ...stamp]);
}

void main() {
  group('stamps', () {
    test('a made stamp is valid for its cost and its value is at least it', () {
      final m = _bytes(32, 1);
      final s = lxmfMakeStamp(m, 12, rng: Random(1));
      expect(lxmfStampValid(m, s, 12), isTrue);
      expect(lxmfStampValue(m, s), greaterThanOrEqualTo(12));
    });

    test('a stamp is tied to its material', () {
      final m = _bytes(32, 2);
      final s = lxmfMakeStamp(m, 14, rng: Random(2));
      // Another material almost never has 14 leading zero bits with it.
      expect(lxmfStampValid(_bytes(32, 3), s, 14), isFalse);
    });

    test('a stamp made by RNS 1.x (Stamps.generate_stamp) is valid here', () {
      // Made by the upstream reference: material bytes 0..31, cost 12.
      final mat = Uint8List.fromList(List.generate(32, (i) => i));
      final h = '31e54fb3492b0070fddf730324a4938e6007a1ee360498efc8c6c50cc3de8840';
      final st = Uint8List.fromList([
        for (var i = 0; i < h.length; i += 2)
          int.parse(h.substring(i, i + 2), radix: 16),
      ]);
      expect(lxmfStampValid(mat, st, 12), isTrue);
      expect(lxmfStampValue(mat, st), 14);
    });

    test('cost 0 takes anything, a wrong size takes nothing', () {
      expect(lxmfStampValid(_bytes(32, 4), _bytes(32, 5), 0), isTrue);
      expect(lxmfStampValid(_bytes(32, 4), _bytes(31, 5), 0), isFalse);
    });
  });

  group('announce', () {
    test('our app data reads back as a node a client would use', () async {
      final id = await RnsIdentity.generate();
      final node = LxmfPropagationNode(
          identity: id,
          store: LxmfMemoryPropagationStore(),
          name: 'X3N5K5',
          version: '1.17.11');
      final a = LxmfPropAnnounce.parse(msgpackDecode(node.appData()));
      expect(a, isNotNull);
      expect(a!.enabled, isTrue);
      expect(a.name, 'X3N5K5');
      expect(a.impl, 'xprs');
      expect(a.stampCost, 16);
      expect(a.stampFlex, 0);
      expect(a.transferLimitKb, 256);
      final raw = msgpackDecode(node.appData()) as List;
      expect(raw.length, 8, reason: 'LXMF wants at least 7 items');
      expect(raw[0], false);
    });

    test('old or short app data is not a node', () {
      expect(LxmfPropAnnounce.parse(msgpackDecode(msgpackEncode([false, 1]))),
          isNull);
      expect(LxmfPropAnnounce.parse(null), isNull);
    });
  });

  test('forceStamp stamps one announce while the fleet switch is off',
      () async {
    expect(RnsStamps.stampAnnounces, isFalse);
    final id = await RnsIdentity.generate();
    final node = LxmfPropagationNode(
        identity: id, store: LxmfMemoryPropagationStore(), name: 'X3TEST');
    final ad = node.appData();
    final plain = await RnsAnnounceBuilder.build(
        id, kLxmfApp, kLxmfPropagationAspects, appData: ad);
    final stamped = await RnsAnnounceBuilder.build(
        id, kLxmfApp, kLxmfPropagationAspects,
        appData: ad, forceStamp: true);
    final a = (await validateAnnounce(plain))!;
    final b = (await validateAnnounce(stamped))!;
    expect(a.stampValue, isNull);
    expect(b.stampValue, isNotNull);
    expect(b.appData, ad, reason: 'the stamp block is taken off again');
    expect(LxmfPropAnnounce.parse(msgpackDecode(b.appData))?.name, 'X3TEST');
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('only the destinations named in stampDestinations are stamped',
      () async {
    final id = await RnsIdentity.generate();
    final lx = RnsDestination.hash(id, kLxmfApp, kLxmfDeliveryAspects);
    final hex = lx.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
    RnsStamps.stampDestinations.add(hex);
    addTearDown(RnsStamps.stampDestinations.clear);
    final named = await RnsAnnounceBuilder.build(
        id, kLxmfApp, kLxmfDeliveryAspects,
        appData: Uint8List.fromList('X1TEST'.codeUnits));
    final other = await RnsAnnounceBuilder.build(id, 'xprs', ['chat'],
        appData: Uint8List.fromList('X1TEST'.codeUnits));
    expect((await validateAnnounce(named))!.stampValue, isNotNull);
    expect((await validateAnnounce(named))!.appData, 'X1TEST'.codeUnits);
    expect((await validateAnnounce(other))!.stampValue, isNull);
    expect(other.data.length, lessThan(named.data.length));
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('a message stamp for the recipient\'s cost, outside hash and signature',
      () async {
    final alice = await RnsIdentity.generate();
    final bob = await RnsIdentity.generate();
    final to = RnsDestination.hash(bob, kLxmfApp, kLxmfDeliveryAspects);
    final m = await LxmfMessage.create(
        destinationHash: to, source: alice, content: 'hi', stampCost: 8,
        timestamp: 1000);
    final plain = await LxmfMessage.create(
        destinationHash: to, source: alice, content: 'hi', timestamp: 1000);
    expect(m.hash, plain.hash, reason: 'the stamp is not hashed');
    expect(m.stamp, hasLength(kLxmfStampSize));
    expect(lxmfStampValid(m.hash, m.stamp!, 8), isTrue);
    final back = LxmfMessage.unpack(m.packed)!;
    expect(back.stamp, m.stamp);
    expect(back.hash, m.hash);
    expect(await back.verify(alice), isTrue);
  }, timeout: const Timeout(Duration(minutes: 2)));

  test('a single packet in either form: LXMF\'s (no destination) and the old one',
      () {
    final dest = Uint8List.fromList(List.generate(16, (i) => i + 1));
    final rest = Uint8List.fromList(List.generate(100, (i) => 200 - i));
    final whole = Uint8List.fromList([...dest, ...rest]);
    expect(lxmfOpportunisticToPacked(whole, dest), whole);
    expect(lxmfOpportunisticToPacked(rest, dest), whole);
  });

  test('a message left with a node: kept, listed, served, and the recipient opens it',
      () async {
    final alice = await RnsIdentity.generate();
    final bob = await RnsIdentity.generate();
    final nodeId = await RnsIdentity.generate();
    final to = RnsDestination.hash(bob, kLxmfApp, kLxmfDeliveryAspects);
    final m = await LxmfMessage.create(
        destinationHash: to, source: alice, content: 'while you were away');
    final node = LxmfPropagationNode(
        identity: nodeId, store: LxmfMemoryPropagationStore(), stampCost: 8);
    final entry = await lxmfPropagationEntry(m, bob, 8);
    final r = await node.ingest(msgpackDecode(msgpackEncode([1.0, [entry]])));
    expect(r!.accepted, 1);
    final ids = await node.answerGet([null, null], bob) as List;
    expect(ids, hasLength(1));
    final got = await node.answerGet([ids, <Object>[]], bob) as List;
    final data = got.single as Uint8List;
    // The recipient: the destination, then its own key opens the rest.
    final plain = await bob.decrypt(Uint8List.sublistView(data, 16));
    final back = LxmfMessage.unpack(Uint8List.fromList([...to, ...plain]))!;
    expect(back.hash, m.hash);
    expect(back.contentString, 'while you were away');
  }, timeout: const Timeout(Duration(minutes: 2)));

  group('node logic', () {
    test('upload keeps stamped entries, refuses bad stamps and copies',
        () async {
      final id = await RnsIdentity.generate();
      final node = LxmfPropagationNode(
          identity: id, store: LxmfMemoryPropagationStore(), stampCost: 10);
      final dest = _bytes(16, 7);
      final good = _entry(dest, 140, 10, 1);
      final bad = _entry(dest, 140, 10, 2, badStamp: true);
      final r = await node.ingest([1.0, [good, bad, good]]);
      expect(r!.accepted, 1);
      expect(r.badStamp, 1);
      expect(r.duplicate, 1);
      expect(r.allStamped, isFalse);
    });

    test('an entry for our own delivery address is handed over, not kept',
        () async {
      final id = await RnsIdentity.generate();
      Uint8List? got;
      final store = LxmfMemoryPropagationStore();
      final node = LxmfPropagationNode(
          identity: id,
          store: store,
          stampCost: 8,
          onForUs: (d) async => got = d);
      final ours = RnsDestination.hash(id, kLxmfApp, kLxmfDeliveryAspects);
      final r = await node.ingest([1.0, [_entry(ours, 120, 8, 3)]]);
      expect(r!.forUs, 1);
      expect(got!.sublist(0, 16), ours);
      expect(store.count, 0);
    });

    test('too big for the transfer limit is refused', () async {
      final id = await RnsIdentity.generate();
      final node = LxmfPropagationNode(
          identity: id,
          store: LxmfMemoryPropagationStore(),
          stampCost: 4,
          transferLimitKb: 1);
      final r = await node.ingest([1.0, [_entry(_bytes(16, 9), 1200, 4, 4)]]);
      expect(r!.tooBig, 1);
    });

    test('/get needs an identity', () async {
      final id = await RnsIdentity.generate();
      final node = LxmfPropagationNode(
          identity: id, store: LxmfMemoryPropagationStore());
      expect(await node.answerGet([null, null], null),
          LxmfPropError.noIdentity);
    });

    test('the memory store drops the oldest past its byte cap', () async {
      final s = LxmfMemoryPropagationStore(maxBytes: 300);
      final d = _bytes(16, 1);
      expect(await s.put(_bytes(32, 1), d, _bytes(200, 1), 0), isTrue);
      expect(await s.put(_bytes(32, 2), d, _bytes(200, 2), 0), isTrue);
      expect(await s.has(_bytes(32, 1)), isFalse);
      expect(await s.has(_bytes(32, 2)), isTrue);
      expect(s.bytes, 200);
    });
  });

  group('link', () {
    test('identify proves the initiator, a tampered one does not', () async {
      final dest = await RnsIdentity.generate();
      final me = await RnsIdentity.generate();
      final ini = await RnsLink.initiator(
          RnsIdentity.fromPublicKey(dest.getPublicKey()), 'lxmf',
          ['propagation']);
      final res = await RnsLink.responder(dest, ini.buildRequest());
      final rtt = await ini.handleProof(await res.buildProof());
      res.handleRtt(rtt!);
      final idp = await ini.identifyPacket(me);
      expect(idp.context, RnsContext.linkIdentify);
      expect(await res.handleIdentify(idp), isTrue);
      expect(res.remoteIdentity!.hash, me.hash);

      // An identify made on another link does not open on this one.
      final ini2 = await RnsLink.initiator(
          RnsIdentity.fromPublicKey(dest.getPublicKey()), 'lxmf',
          ['propagation']);
      final res2 = await RnsLink.responder(dest, ini2.buildRequest());
      res2.handleRtt((await ini2.handleProof(await res2.buildProof()))!);
      expect(await res2.handleIdentify(await ini.identifyPacket(me)), isFalse);
      expect(res2.remoteIdentity, isNull);
    });

    test('a packet proof is the packet hash and a good signature', () async {
      final dest = await RnsIdentity.generate();
      final ini = await RnsLink.initiator(
          RnsIdentity.fromPublicKey(dest.getPublicKey()), 'lxmf',
          ['propagation']);
      final res = await RnsLink.responder(dest, ini.buildRequest());
      final rtt = await ini.handleProof(await res.buildProof());
      res.handleRtt(rtt!);
      final pkt = RnsPacket.parse(
          ini.encrypt(Uint8List.fromList([1, 2, 3])).pack())!;
      final proof = await res.provePacket(pkt);
      expect(proof.packetType, RnsPacketType.proof);
      final h = pkt.packetHash();
      expect(proof.data.sublist(0, 32), h);
      expect(
          await dest.validate(Uint8List.fromList(proof.data.sublist(32)), h),
          isTrue);
    });
  });

  test('a client session against a router running a node', () async {
    final nodeId = await RnsIdentity.generate();
    final out = <Uint8List>[];
    final router = LxmfRouter(identity: nodeId, send: out.add);
    router.propagationNode = LxmfPropagationNode(
        identity: nodeId,
        store: LxmfMemoryPropagationStore(),
        stampCost: 8,
        onForUs: router.deliverPropagated);

    // The recipient, who will come and fetch.
    final bob = await RnsIdentity.generate();
    final bobDelivery =
        RnsDestination.hash(bob, kLxmfApp, kLxmfDeliveryAspects);

    Future<RnsLink> open() async {
      final link = await RnsLink.initiator(
          RnsIdentity.fromPublicKey(nodeId.getPublicKey()), 'lxmf',
          ['propagation']);
      out.clear();
      expect(await router.handlePacket(RnsPacket.parse(
          link.buildRequest().pack())!), isTrue);
      final proof = RnsPacket.parse(out.single)!;
      final rtt = await link.handleProof(proof);
      await router.handlePacket(RnsPacket.parse(rtt!.pack())!);
      return link;
    }

    Future<Object?> request(RnsLink link, Object? data) async {
      out.clear();
      final req = msgpackEncode([
        DateTime.now().millisecondsSinceEpoch / 1000.0,
        RnsCrypto.truncatedHash(kLxmfGetPath.codeUnits),
        data,
      ]);
      await router.handlePacket(RnsPacket.parse(
          link.encrypt(req, context: RnsContext.request).pack())!);
      final resp = RnsPacket.parse(out.single)!;
      expect(resp.context, RnsContext.response);
      final r = msgpackDecode(link.decrypt(resp)) as List;
      return r[1];
    }

    // Alice uploads one message for Bob.
    final alice = await open();
    final entry = _entry(bobDelivery, 150, 8, 11);
    out.clear();
    final up = RnsPacket.parse(
        alice.encrypt(msgpackEncode([1.0, [entry]])).pack())!;
    await router.handlePacket(up);
    final proof = RnsPacket.parse(out.single)!;
    expect(proof.packetType, RnsPacketType.proof);
    expect(proof.data.sublist(0, 32), up.packetHash());
    expect(router.propagationNode!.stored, 1);

    // Bob connects, identifies, lists, fetches, then says he has it.
    final link = await open();
    out.clear();
    await router.handlePacket(
        RnsPacket.parse((await link.identifyPacket(bob)).pack())!);
    final ids = await request(link, [null, null]) as List;
    expect(ids, hasLength(1));
    final tid = RnsCrypto.fullHash(entry.sublist(0, entry.length - 32));
    expect(ids.single, tid);
    final got = await request(link, [ids, <Object?>[]]) as List;
    expect(got.single, entry.sublist(0, entry.length - 32),
        reason: 'served without its stamp');
    final after = await request(link, [<Object?>[], ids]) as List;
    expect(after, isEmpty);
    expect(await request(link, [null, null]), isEmpty,
        reason: 'purged once Bob had it');

    // Somebody else asking sees nothing of Bob's.
    final eve = await RnsIdentity.generate();
    final router2Link = await open();
    await router.handlePacket(
        RnsPacket.parse((await router2Link.identifyPacket(eve)).pack())!);
    expect(await request(router2Link, [null, null]), isEmpty);
  });

  test('lxmfFetchFromNode: identify, list, fetch, purge against a router node',
      () async {
    final nodeId = await RnsIdentity.generate();
    late RnsRequestClient client;
    final router = LxmfRouter(
        identity: nodeId,
        send: (raw) {
          final p = RnsPacket.parse(raw);
          if (p != null) Future(() => client.handlePacket(p));
        });
    final node = router.propagationNode = LxmfPropagationNode(
        identity: nodeId, store: LxmfMemoryPropagationStore(), stampCost: 8);
    final alice = await RnsIdentity.generate();
    final bob = await RnsIdentity.generate();
    final to = RnsDestination.hash(bob, kLxmfApp, kLxmfDeliveryAspects);
    final m = await LxmfMessage.create(
        destinationHash: to, source: alice, content: 'fetched later');
    await node.ingest([1.0, [await lxmfPropagationEntry(m, bob, 8)]]);
    client = RnsRequestClient(
      peer: RnsIdentity.fromPublicKey(nodeId.getPublicKey()),
      appName: kLxmfApp,
      aspects: kLxmfPropagationAspects,
      send: (raw) {
        final p = RnsPacket.parse(raw);
        if (p != null) Future(() => router.handlePacket(p));
      },
      nextHopForDest: (_) => null,
      hasPathForDest: (_) => true,
    );
    final got = await lxmfFetchFromNode(client, bob,
        timeout: const Duration(seconds: 10));
    expect(got, hasLength(1));
    final plain = await bob.decrypt(Uint8List.sublistView(got.single, 16));
    expect(LxmfMessage.unpack(Uint8List.fromList([...to, ...plain]))!.hash, m.hash);
    // Purged: the node holds nothing more for Bob.
    await Future<void>.delayed(const Duration(milliseconds: 50));
    expect(await node.store.heldFor(to), isEmpty);
    client.close();
  }, timeout: const Timeout(Duration(minutes: 2)));
}
