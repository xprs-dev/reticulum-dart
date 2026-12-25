// Network stamps against Reticulum 1.6.2's own functions: the vectors in
// test/fixtures/stamps_rns_1_6_2.json were made by tool/stamp_vectors.py,
// which runs RNS/Stamps.py's cost, target, value and validity code.
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:reticulum/reticulum.dart';
import 'package:test/test.dart';

Uint8List _hex(String h) => Uint8List.fromList(
    [for (var i = 0; i < h.length; i += 2) int.parse(h.substring(i, i + 2), radix: 16)]);

void main() {
  final vec = jsonDecode(
          File('test/fixtures/stamps_rns_1_6_2.json').readAsStringSync())
      as Map<String, dynamic>;

  test('the mantissa table is Python\'s (TAB_DIGEST)', () {
    expect(RnsStamps.tab, hasLength(RnsStamps.costFp));
    expect(RnsStamps.tab.first, 1 << RnsStamps.mantissaBits);
    expect(
        crypto.sha256.convert(utf8.encode(RnsStamps.tab.join(','))).toString(),
        '55ba3ce1df224895b0dfdc102eb4359fc2f5a7efefee68df0cc90c8a8ac24f48');
  });

  test('costs, their bytes and targets', () {
    for (final t in vec['targets'] as List) {
      final cost = (t[0] as num).toDouble();
      expect(RnsStamps.costToFp(cost), t[1], reason: 'fp of $cost');
      expect(RnsStamps.targetFromFp(t[1] as int).toString(), t[2],
          reason: 'target of $cost');
      expect(RnsStamps.costToBytes(cost), t[3], reason: 'bytes of $cost');
    }
  });

  test('stamp values', () {
    for (final v in vec['values'] as List) {
      expect(RnsStamps.value(_hex(v[0] as String), _hex(v[1] as String)),
          (v[2] as num).toDouble(),
          reason: 'workblock ${v[0]} stamp ${v[1]}');
    }
  });

  test('stamp validity', () {
    var valid = 0;
    for (final v in vec['valid'] as List) {
      final ok = RnsStamps.valid(
          _hex(v[1] as String), (v[2] as num).toDouble(), _hex(v[0] as String));
      expect(ok, v[3], reason: 'workblock ${v[0]} stamp ${v[1]} cost ${v[2]}');
      if (ok) valid++;
    }
    expect(valid, greaterThan(20), reason: 'both answers are exercised');
  });

  test('the prefix hash is SHA-256, for every split of the input', () {
    final rnd = Random(3);
    for (final pre in [0, 1, 31, 55, 56, 63, 64, 65, 90, 127, 128, 200]) {
      for (final suf in [0, 1, 14, 32, 64]) {
        final p = Uint8List.fromList(List.generate(pre, (_) => rnd.nextInt(256)));
        final s = Uint8List.fromList(List.generate(suf, (_) => rnd.nextInt(256)));
        expect(PrefixSha256(p, suf).digest(s),
            crypto.sha256.convert([...p, ...s]).bytes,
            reason: 'prefix $pre suffix $suf');
      }
    }
  });

  test('a generated stamp meets its cost; Python reads its value', () async {
    final material = Uint8List.fromList(List.generate(90, (i) => i * 7));
    final stamp = await RnsStamps.generate(material, 12.5);
    expect(stamp, hasLength(RnsStamps.stampLength));
    expect(RnsStamps.valid(stamp!, 12.5, material), isTrue);
    expect(RnsStamps.value(material, stamp), greaterThanOrEqualTo(12.5));
  });

  test('an announce\'s stamp block: marker, flags, stamp, cost fraction then '
      'integer', () {
    final stamp = Uint8List.fromList(List.filled(14, 0xAB));
    final b = RnsStamps.extPayload(stamp, 12.5);
    expect(b, hasLength(RnsStamps.extPayloadLength));
    expect(b.first, 0xC1);
    expect(b[1], 0);
    expect(b.sublist(2, 16), stamp);
    expect(b[16], 128, reason: '0.5 in 1/256ths');
    expect(b[17], 12);
  });

  group('stamped announces', () {
    test('a valid stamp is taken off the app_data, its value and link cost '
        'kept; the signature covers it', () async {
      final id = await RnsIdentity.generate();
      final dest = RnsDestination.hash(id, 'stamptest', const ['a']);
      final nh = RnsDestination.nameHash('stamptest', const ['a']);
      final mat = RnsStamps.destinationMaterial(dest, id.getPublicKey(), nh);
      final stamp = await RnsStamps.generate(mat, 8);
      final old = RnsStamps.announceCost;
      RnsStamps.announceCost = 8;
      addTearDown(() => RnsStamps.announceCost = old);
      final pkt = await RnsAnnounceBuilder.build(id, 'stamptest', const ['a'],
          appData: Uint8List.fromList('X3ABCD'.codeUnits),
          stamp: stamp,
          linkCost: 12.5);
      final ann = await validateAnnounce(RnsPacket.parse(pkt.pack())!);
      expect(ann, isNotNull);
      expect(String.fromCharCodes(ann!.appData), 'X3ABCD');
      expect(ann.signedAppData.length, 6 + RnsStamps.extPayloadLength);
      expect(ann.stampValue, greaterThanOrEqualTo(8));
      expect(ann.linkCost, 12.5);
    });

    test('an insufficient stamp stays in the app_data, as Python leaves it; '
        'enforcement drops it', () async {
      final id = await RnsIdentity.generate();
      final pkt = await RnsAnnounceBuilder.build(id, 'stamptest', const ['b'],
          appData: Uint8List.fromList('X3ABCD'.codeUnits),
          stamp: Uint8List(14));
      final ann = await validateAnnounce(RnsPacket.parse(pkt.pack())!);
      expect(ann!.stampValue, isNull);
      expect(ann.appData.length, 6 + RnsStamps.extPayloadLength);
      RnsStamps.enforceAnnounces = true;
      addTearDown(() => RnsStamps.enforceAnnounces = false);
      expect(await validateAnnounce(RnsPacket.parse(pkt.pack())!), isNull);
    });

    test('an unstamped announce is read as before', () async {
      final id = await RnsIdentity.generate();
      final pkt = await RnsAnnounceBuilder.build(id, 'stamptest', const ['c'],
          appData: Uint8List.fromList('X3ABCD'.codeUnits));
      final ann = await validateAnnounce(RnsPacket.parse(pkt.pack())!);
      expect(String.fromCharCodes(ann!.appData), 'X3ABCD');
      expect(ann.stampValue, isNull);
    });
  });

  group('stamped path requests', () {
    test('70 clients of this hub share one stamp; each uplink has its '
        'own; the LAN has a tag of its own and no stamp', () async {
      final clients = [for (var i = 0; i < 70; i++) _Sink('lanhub#$i')];
      final others = [
        _Sink('up1', uplink: true),
        _Sink('up2', uplink: true),
        _Sink('lan', speedRank: 3),
      ];
      final t = RnsTransport(transportId: Uint8List(16)..[0] = 7);
      [...clients, ...others].forEach(t.addInterface);
      t.requestPath(Uint8List.fromList(List.generate(16, (i) => i * 3)));
      await t.pathRequestsSent;
      expect(t.pathRequestStamps, 3);
      String tag(_Sink s) {
        final p = RnsPacket.parse(s.sent.single)!;
        expect(RnsStamps.pathRequestStamped(p.data), s.label != 'lan');
        return p.data.sublist(32, 48).join(',');
      }

      expect({for (final c in clients) tag(c)}, hasLength(1));
      expect({tag(clients.first), for (final o in others) tag(o)},
          hasLength(4));
    });

    test('each uplink gets its own tag, stamped for it; 64 bytes, as '
        'Python 1.6 sends', () async {
      final a = _Sink('a', uplink: true), b = _Sink('b', uplink: true);
      final t = RnsTransport(transportId: Uint8List(16)..[0] = 7)
        ..addInterface(a)
        ..addInterface(b);
      final dest = Uint8List.fromList(List.generate(16, (i) => i * 3));
      t.requestPath(dest);
      await t.pathRequestsSent;
      for (final s in [a, b]) {
        final p = RnsPacket.parse(s.sent.single)!;
        expect(p.data.length, 64);
        expect(p.data.sublist(0, 16), dest);
        expect(p.data[0x30], RnsStamps.extMarker);
        expect(RnsStamps.pathRequestStamped(p.data), isTrue);
      }
      expect(RnsPacket.parse(a.sent.single)!.data.sublist(32, 48),
          isNot(RnsPacket.parse(b.sent.single)!.data.sublist(32, 48)));
    });

    test('enforced, an unstamped request is not answered; a stamped one is',
        () async {
      final hub = RnsTransport(transportId: Uint8List(16)..[0] = 9);
      final up = _Sink('up'), lan = _Sink('lan');
      hub
        ..addInterface(up)
        ..addInterface(lan);
      final x = await RnsIdentity.generate();
      final ann = await RnsAnnounceBuilder.build(x, 'prstamp', const ['x']);
      expect(await hub.ingest(ann, 'up'), isNotNull);
      RnsStamps.enforcePathRequests = true;
      addTearDown(() => RnsStamps.enforcePathRequests = false);

      Future<RnsPacket> ask({required bool stamped}) async {
        final s = _Sink('ask');
        final asker = RnsTransport(transportId: Uint8List(16)..[0] = 1)
          ..addInterface(s);
        RnsStamps.stampPathRequests = stamped;
        addTearDown(() => RnsStamps.stampPathRequests = true);
        asker.requestPath(ann.destHash);
        await asker.pathRequestsSent;
        return RnsPacket.parse(s.sent.single)!;
      }

      lan.sent.clear();
      await hub.ingest(await ask(stamped: false), 'lan');
      expect(lan.sent, isEmpty);
      await hub.ingest(await ask(stamped: true), 'lan');
      expect(lan.sent, hasLength(1));
    });
  });

  test('with stampAnnounces, each destination is stamped once and kept',
      () async {
    final kept = <String, Uint8List>{};
    RnsStamps.stampAnnounces = true;
    RnsStamps.saveStamp = (k, v) => kept[k] = v;
    RnsStamps.loadStamp = (k) => kept[k];
    addTearDown(() {
      RnsStamps.stampAnnounces = false;
      RnsStamps.saveStamp = null;
      RnsStamps.loadStamp = null;
    });
    final id = await RnsIdentity.generate();
    final a = await RnsAnnounceBuilder.build(id, 'stampkept', const ['a'],
        appData: Uint8List.fromList('X3ABCD'.codeUnits));
    final b = await RnsAnnounceBuilder.build(id, 'stampkept', const ['a'],
        appData: Uint8List.fromList('X3ABCD'.codeUnits));
    expect(kept, hasLength(1));
    for (final p in [a, b]) {
      final ann = await validateAnnounce(RnsPacket.parse(p.pack())!);
      expect(String.fromCharCodes(ann!.appData), 'X3ABCD');
      expect(ann.stampValue, greaterThanOrEqualTo(RnsStamps.destinationCost));
    }
  }, timeout: const Timeout(Duration(minutes: 3)));
}

class _Sink extends RnsInterface {
  _Sink(this._label, {this.uplink = false, this.speedRank = 2});
  final String _label;
  @override
  final bool uplink;
  @override
  final int speedRank;
  final List<Uint8List> sent = [];
  @override
  String get label => _label;
  @override
  void send(Uint8List raw) => sent.add(raw);
}