/*
 * [DirectLanes] with sockets: the WebRTC connections live in an isolate of
 * their own (its DTLS and SCTP are Dart, and cost what encryption costs),
 * started with the first lane and ended a minute after the last.
 */
import 'dart:async';
import 'dart:io';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:webrtc_dart/cipher.dart';
import 'package:webrtc_dart/webrtc_dart.dart';

import 'aes_gcm_io.dart';
import 'direct_lanes.dart';
import 'rns_packet.dart';
import 'rns_transport.dart';

DirectLanes? createDirectLanes(DirectLaneEvents events, List<String> stun,
        void Function(String)? log) =>
    _Lanes(events, stun, log);

/// The largest Reticulum packet a lane carries in one message. As on a
/// hub's TCP: a piece is asked for part by part, and with small parts most of
/// the time on a long way went into asking.
const int _laneMtu = kRnsLinkMtuMax;

class _Lane implements RnsInterface {
  _Lane(this.id, this.offered, this._send);
  final String id;
  final bool offered;
  final void Function(List<Object?>) _send;
  bool up = false;
  final Completer<bool> ready = Completer<bool>();

  @override
  String get label => DirectLanes.labelOf(id);
  @override
  int get speedRank => 4;
  @override
  int get hardwareMtu => _laneMtu;
  @override
  bool get announceOnly => false;
  @override
  bool get edge => false;
  @override
  bool get uplink => false;

  // Two devices and a file between them: no announces of others.
  @override
  bool get quiet => true;
  @override
  bool get client => false;

  @override
  void send(Uint8List packetRaw) {
    if (up) _send(['tx', id, packetRaw]);
  }
}

class _Lanes implements DirectLanes {
  _Lanes(this.events, this.stun, this.log);
  final DirectLaneEvents events;
  final List<String> stun;
  final void Function(String)? log;

  final Map<String, _Lane> _lanes = {};
  final Map<String, Completer<Uint8List?>> _signals = {};
  Isolate? _iso;
  ReceivePort? _port;
  Future<SendPort?>? _starting;
  SendPort? _cmd;
  Timer? _end;
  bool _closed = false;

  @override
  int get open => _lanes.values.where((l) => l.up).length;

  Future<SendPort?> _worker() {
    _end?.cancel();
    _end = null;
    return _starting ??= () async {
      final port = ReceivePort();
      final hello = Completer<SendPort?>();
      _port = port;
      port.listen((m) {
        if (m is SendPort) {
          _cmd = m;
          hello.complete(m);
        } else if (m == null) {
          // The isolate ended by itself.
          if (!hello.isCompleted) hello.complete(null);
          _gone();
        } else if (m is List) {
          _on(m);
        }
      });
      try {
        _iso = await Isolate.spawn(_workerMain, (port.sendPort, stun),
            debugName: 'rns-direct', onExit: port.sendPort);
      } catch (e) {
        log?.call('direct: no worker: $e');
        if (!hello.isCompleted) hello.complete(null);
      }
      return hello.future;
    }();
  }

  void _gone() {
    _port?.close();
    _port = null;
    _iso = null;
    _cmd = null;
    _starting = null;
    for (final id in _lanes.keys.toList()) {
      _down(id);
    }
  }

  void _on(List m) {
    final id = m[1] as String;
    final l = _lanes[id];
    switch (m[0]) {
      case 'log':
        log?.call('direct: ${m[2]}');
      case 'rx':
        if (l == null || !l.up) return;
        final raw = m[2] as Uint8List;
        final p = RnsPacket.parse(raw);
        if (p != null && directLaneCarries(p)) events.onPacket(raw, l.label);
      case 'signal':
        log?.call('direct: signal of $id after ${m[3]} ms, ${m[4]} addresses, '
            '${m[5]} seen from outside');
        _signals.remove(id)?.complete(m[2] as Uint8List?);
      case 'up':
        if (l == null || l.up) return;
        l.up = true;
        log?.call('direct: ${l.label} up (${m[2]})');
        events.onUp(l, l.offered);
        if (!l.ready.isCompleted) l.ready.complete(true);
      case 'down':
        log?.call('direct: ${l?.label ?? id} closed: ${m[2]}');
        _down(id);
    }
  }

  void _down(String id) {
    _signals.remove(id)?.complete(null);
    final l = _lanes.remove(id);
    if (l != null) {
      final was = l.up;
      l.up = false;
      if (!l.ready.isCompleted) l.ready.complete(false);
      if (was) events.onDown(l);
    }
    if (_lanes.isEmpty && _iso != null) {
      _end ??= Timer(const Duration(minutes: 1), () {
        _end = null;
        if (_lanes.isEmpty) _iso?.kill();
      });
    }
  }

  Future<Uint8List?> _signal(String id, bool offered, Uint8List? offer) async {
    if (_closed || _lanes.containsKey(id) || _lanes.length >= DirectLanes.most) {
      return null;
    }
    _lanes[id] = _Lane(id, offered, (m) => _cmd?.send(m));
    final w = await _worker();
    if (w == null) {
      _down(id);
      return null;
    }
    final c = _signals[id] = Completer<Uint8List?>();
    w.send(['open', id, offer, DirectLanes.upWithin.inMilliseconds,
        DirectLanes.idle.inMilliseconds]);
    return c.future;
  }

  @override
  Future<Uint8List?> offer(String id) => _signal(id, true, null);

  @override
  Future<Uint8List?> answer(String id, Uint8List offer) =>
      _signal(id, false, offer);

  @override
  Future<bool> accept(String id, Uint8List answer) {
    final l = _lanes[id];
    if (l == null) return Future.value(false);
    _cmd?.send(['accept', id, answer]);
    return l.ready.future;
  }

  @override
  void drop(String label) {
    final id =
        _lanes.values.where((l) => l.label == label).map((l) => l.id).firstOrNull;
    if (id == null) return;
    _cmd?.send(['close', id]);
    _down(id);
  }

  @override
  void close() {
    _closed = true;
    _end?.cancel();
    for (final id in _lanes.keys.toList()) {
      _down(id);
    }
    _end?.cancel();
    _iso?.kill();
  }
}

// The worker.

void _workerMain((SendPort, List<String>) a) {
  final (out, stun) = a;
  final conns = <String, _Conn>{};
  CryptoConfig.custom = TableAesGcm.new;
  runZonedGuarded(() {
    final inbox = ReceivePort();
    out.send(inbox.sendPort);
    inbox.listen((m) {
      m as List;
      final id = m[1] as String;
      switch (m[0]) {
        case 'open':
          final c = conns[id] = _Conn(id, out, stun, Duration(milliseconds: m[4] as int),
              () => conns.remove(id));
          unawaited(c.start(m[2] as Uint8List?, Duration(milliseconds: m[3] as int)));
        case 'accept':
          unawaited(conns[id]?.accept(m[2] as Uint8List));
        case 'close':
          conns[id]?.end('silent');
        case 'tx':
          conns[id]?.tx(m[2] as Uint8List);
      }
    });
    // A socket error the library does not catch closes nothing by itself:
    // the lane it belongs to goes silent and is closed for that.
  }, (e, _) => out.send(['log', '', '$e']));
}

class _Conn {
  _Conn(this.id, this.out, this.stun, this.idle, this.onEnd);
  final String id;
  final SendPort out;
  final List<String> stun;
  final Duration idle;
  final void Function() onEnd;

  RTCPeerConnection? pc;

  /// An [RTCDataChannel], or the library's stand-in for one until the
  /// connection is there (they share no type).
  dynamic ch;
  Timer? _deadline;
  bool _ended = false, _up = false;
  int _lastMs = 0;
  final Stopwatch _t = Stopwatch()..start();

  void _until(Duration within) {
    _deadline?.cancel();
    _deadline = Timer(within, () => end('not up in ${within.inSeconds} s '
        '(ice ${pc?.iceConnectionState.name}, '
        'connection ${pc?.connectionState.name})'));
  }

  Duration _within = Duration.zero;

  Future<void> start(Uint8List? offer, Duration within) async {
    _within = within;
    // An offer first waits for its answer.
    _until(offer == null ? within * 2 : within);
    try {
      final p = pc = RTCPeerConnection(RtcConfiguration(
          // Asked twice. Our own hub answers in a fraction of it, except
          // behind a line full of uploads, when a lane is worth the most.
          stunTimeout: const Duration(milliseconds: 1000),
          iceServers: [
        if (stun.isNotEmpty) IceServer(urls: [for (final s in stun) 'stun:$s'])
          ]));
      await p.waitForReady();
      final found = <DirectCandidate>[];
      p.onIceCandidate.listen((c) {
        final a = InternetAddress.tryParse(c.host);
        if (a != null && c.transport.toLowerCase() == 'udp') {
          found.add(DirectCandidate(a.rawAddress, c.port,
              outside: c.type == 'srflx'));
        }
      });
      p.onConnectionStateChange.listen((s) {
        // Not on `disconnected`: that is one lost packet of its own checks,
        // and it is `failed` after six. A link that goes silent says so
        // sooner (DirectLanes.drop).
        if (s == PeerConnectionState.failed ||
            s == PeerConnectionState.closed) {
          end('connection ${s.name}');
        }
      });
      final gathered = p.onIceGatheringStateChange
          .firstWhere((s) => s == IceGatheringState.complete,
              orElse: () => IceGatheringState.complete);
      final RTCSessionDescription mine;
      if (offer == null) {
        _channel(p.createDataChannel('rns'));
        mine = await p.createOffer();
      } else {
        p.onDataChannel.listen(_channel);
        if (!await _remote(offer, 'offer')) return end('not an offer');
        mine = await p.createAnswer();
      }
      await p.setLocalDescription(mine);
      if (p.iceGatheringState != IceGatheringState.complete) {
        await gathered.timeout(const Duration(milliseconds: 2200),
            onTimeout: () => IceGatheringState.complete);
      }
      // The end of the gathering is said before its last find is handed on:
      // on a device with one network that was its address outside.
      await Future<void>.delayed(const Duration(milliseconds: 10));
      if (_ended) return;
      if (found.isEmpty) return end('no address to give');
      out.send(['signal', id, _pack(mine.sdp, found), _t.elapsedMilliseconds,
          found.length, found.where((c) => c.outside).length]);
    } catch (e) {
      end('$e');
    }
  }

  Future<void> accept(Uint8List answer) async {
    if (!_up && !_ended) _until(_within);
    try {
      if (!await _remote(answer, 'answer')) end('not an answer');
    } catch (e) {
      end('$e');
    }
  }

  void _channel(dynamic c) {
    ch = c;
    void opened() {
      if (_up || _ended) return;
      _up = true;
      _deadline?.cancel();
      _lastMs = DateTime.now().millisecondsSinceEpoch;
      _watchIdle(idle);
      out.send(['up', id, stun.isEmpty ? 'no stun' : 'stun']);
    }

    (c.onMessage as Stream<dynamic>).listen((m) {
      if (m is! Uint8List) return;
      opened(); // its first words may be here before the state is
      _lastMs = DateTime.now().millisecondsSinceEpoch;
      out.send(['rx', id, m]);
    });
    (c.onStateChange as Stream<DataChannelState>).listen((s) {
      if (s == DataChannelState.open) opened();
      if (s == DataChannelState.closed) end('channel closed');
    });
    if (c.state == DataChannelState.open) opened();
  }

  void tx(Uint8List raw) {
    final c = ch;
    if (c == null || _ended) return;
    _lastMs = DateTime.now().millisecondsSinceEpoch;
    unawaited((c.sendBinary(raw) as Future<void>).catchError((Object e) => end('$e')));
  }

  /// Closed [idle] after the last packet: one timer, set again for what is
  /// left when there was one meanwhile.
  void _watchIdle(Duration wait) {
    _deadline = Timer(wait, () {
      final left = idle.inMilliseconds -
          (DateTime.now().millisecondsSinceEpoch - _lastMs);
      left <= 0 ? end('idle') : _watchIdle(Duration(milliseconds: left));
    });
  }

  void end(String why) {
    if (_ended) return;
    _ended = true;
    _deadline?.cancel();
    onEnd();
    out.send(['down', id, why]);
    unawaited(pc?.close().catchError((Object _) {}));
  }

  Uint8List _pack(String sdp, List<DirectCandidate> found) {
    String line(String k) => sdp
        .split(RegExp(r'\r?\n'))
        .firstWhere((l) => l.startsWith('a=$k:'))
        .substring(k.length + 3)
        .trim();
    final fp = line('fingerprint').split(' ').last.split(':');
    // The likeliest first, for a signal with room for so many.
    int rank(DirectCandidate c) {
      if (c.outside) return 0;
      if (c.address.length == 4) return 1;
      return c.address[0] & 0xFE == 0xFC ? 3 : 2; // 3: only in the house
    }

    // Seen from outside on several sockets of one address: two are enough.
    var outside = 0;
    final cs = [
      for (final c in found)
        if (!c.outside || outside++ < 2) c
    ]..sort((a, b) => rank(a).compareTo(rank(b)));
    return DirectSignal(
        line('ice-ufrag'),
        line('ice-pwd'),
        Uint8List.fromList([for (final h in fp) int.parse(h, radix: 16)]),
        cs).encode();
  }

  Future<bool> _remote(Uint8List b, String type) async {
    final s = DirectSignal.decode(b);
    if (s == null) return false;
    final fp = s.fingerprint
        .map((v) => v.toRadixString(16).padLeft(2, '0').toUpperCase())
        .join(':');
    await pc!.setRemoteDescription(RTCSessionDescription(
        type: type,
        sdp: [
          'v=0',
          'o=- 1 2 IN IP4 0.0.0.0',
          's=-',
          't=0 0',
          'a=group:BUNDLE 0',
          'a=ice-options:trickle',
          'm=application 9 UDP/DTLS/SCTP webrtc-datachannel',
          'c=IN IP4 0.0.0.0',
          'a=ice-ufrag:${s.ufrag}',
          'a=ice-pwd:${s.pwd}',
          'a=fingerprint:sha-256 $fp',
          'a=setup:${type == 'offer' ? 'actpass' : 'active'}',
          'a=mid:0',
          'a=sctp-port:5000',
          '',
        ].join('\r\n')));
    var n = 0;
    for (final c in s.candidates) {
      final a = InternetAddress.fromRawAddress(c.address);
      if (a.isLoopback || a.isMulticast) continue;
      await pc!.addIceCandidate(RTCIceCandidate.fromSdp(
          '${++n} 1 udp ${(c.outside ? 1694498815 : 2130706431) - n} '
          '${a.address} ${c.port} typ ${c.outside ? 'srflx raddr 0.0.0.0 rport 0' : 'host'}'));
    }
    return true;
  }
}
