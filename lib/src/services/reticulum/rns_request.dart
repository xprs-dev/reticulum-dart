/*
 * Requests and responses over a Reticulum link (RNS Link.request /
 * Destination.register_request_handler), both sides.
 *
 * [RnsRequestServer] answers on one destination: it accepts links to it, and
 * on each link answers REQUEST packets by the path they name. [RnsRequestClient]
 * opens one link to such a destination and sends any number of requests over
 * it, matching responses by request id.
 *
 * Wire (RNS 1.x): a request is msgpack([time_s, path_hash(16), data]) in a
 * packet of context REQUEST, or the payload of a Resource when it does not fit
 * one packet. Its id is the truncated hash of that packed request. A response
 * is msgpack([request_id, data]) in a RESPONSE packet, or a Resource. One
 * Resource travels each way at a time on a link; the rest wait their turn.
 *
 * Transport-agnostic like the other nodes: the owner supplies [send] and feeds
 * inbound packets to handlePacket (true when consumed).
 */
import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'lxmf/lxmf_msgpack.dart';
import 'rns_channel.dart';
import 'rns_crypto.dart';
import 'rns_identity.dart';
import 'rns_link.dart';
import 'rns_packet.dart';
import 'rns_resource.dart';
import 'rns_resource_receiver.dart';
import '../../util/stall_watch.dart';

String _hex(Uint8List b) =>
    b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

/// The largest request or response sent as one packet; past it, a Resource.
const int kRnsRequestInlineMax = 380;

/// A request handler: the request's data (decoded msgpack: bytes, a map, a
/// string or null) and the link it came on; the response data, or null for none.
typedef RnsRequestHandler = Future<Object?> Function(Object? data, RnsLink link);

/// Both directions of one link: single packets, and one Resource at a time
/// each way, the next waiting in [_queue].
class _LinkPipe {
  _LinkPipe(this.link, this.send, this.onPayload);
  final RnsLink link;
  final void Function(Uint8List raw) send;
  /// A whole inbound payload: from a packet of [context], or a Resource (-1).
  /// [packetId] is Reticulum's request id for a payload that came as one
  /// packet: the truncated hash of the packet (Link.handle_request); null
  /// for a Resource, whose request id is the payload's own truncated hash.
  final void Function(Uint8List payload, int context, Uint8List? packetId)
      onPayload;
  RnsResourceSender? _tx;
  RnsResourceReceiver? _rx;
  final List<({Uint8List payload, int context, Uint8List? requestId})> _queue =
      [];
  int lastMs = DateTime.now().millisecondsSinceEpoch;

  /// The channel of this link, once somebody opened it.
  RnsChannel? channel;
  RnsChannel openChannel() => channel ??= RnsChannel(link, send);

  /// Send [payload] as one packet of [context] when it fits, else as a
  /// Resource flagged as a request or a response for [requestId] (Reticulum
  /// accepts only such a Resource for a request or its answer). Returns the
  /// packet's request id (its truncated hash) when it went as one packet.
  Uint8List? sendPayload(Uint8List payload, int context,
      {Uint8List? requestId}) {
    if (payload.length <= kRnsRequestInlineMax) {
      final raw = link.encrypt(payload, context: context).pack();
      send(raw);
      return Uint8List.sublistView(
          RnsPacket.parse(raw)!.packetHash(), 0, kRnsDestHashBytes);
    }
    final out = (payload: payload, context: context, requestId: requestId);
    if (_tx != null) {
      _queue.add(out);
      return null;
    }
    _startTx(out);
    return null;
  }

  void _startTx(
      ({Uint8List payload, int context, Uint8List? requestId}) out) {
    final s = RnsResourceSender(link, out.payload,
        requestId: out.requestId,
        isRequest: out.context == RnsContext.request,
        isResponse: out.context == RnsContext.response)
      ..prepare();
    _tx = s;
    send(s.advertisementPacket().pack());
  }

  void handle(RnsPacket p) {
    lastMs = DateTime.now().millisecondsSinceEpoch;
    if (p.packetType == RnsPacketType.proof && p.context == RnsContext.none) {
      final c = channel;
      if (c != null) unawaited(c.handleProof(p));
      return;
    }
    switch (p.context) {
      case RnsContext.channel:
        channel?.handleData(p);
        break;
      case RnsContext.resourceReq:
        final tx = _tx;
        if (tx != null) {
          for (final part in tx.handleRequest(link.decrypt(p))) {
            send(part.pack());
          }
        }
        break;
      case RnsContext.resourcePrf:
        final tx = _tx;
        if (tx != null && tx.validateProof(p.data)) {
          if (!tx.complete) {
            send(tx.advertisementPacket().pack());
          } else {
            _tx = null;
            if (_queue.isNotEmpty) _startTx(_queue.removeAt(0));
          }
        }
        break;
      case RnsContext.resourceAdv:
      case RnsContext.resourceHmu:
      case RnsContext.resource:
        final rx = _rx ??= RnsResourceReceiver(link);
        for (final out in rx.handle(p)) {
          send(out.pack());
        }
        if (rx.complete) {
          _rx = null;
          final body = rx.payload;
          if (body != null) onPayload(body, -1, null);
        } else if (rx.error != null) {
          _rx = null;
        }
        break;
      case RnsContext.request:
      case RnsContext.response:
        onPayload(link.decrypt(p), p.context,
            Uint8List.sublistView(p.packetHash(), 0, kRnsDestHashBytes));
        break;
      default:
        break;
    }
  }
}

/// Answers requests on [destHash] (one of [identity]'s destinations).
class RnsRequestServer {
  RnsRequestServer({
    required this.identity,
    required this.destHash,
    required this.send,
    this.maxLinks = 16,
    this.idle = const Duration(minutes: 10),
    this.log,
  });

  final RnsIdentity identity;
  final Uint8List destHash;
  final void Function(Uint8List raw) send;
  final int maxLinks;
  final Duration idle;
  final void Function(String msg)? log;

  final Map<String, RnsRequestHandler> _handlers = {};
  final Map<String, _ServerLink> _links = {};

  /// Answer requests for [path] with [handler].
  void register(String path, RnsRequestHandler handler) {
    _handlers[_hex(RnsCrypto.truncatedHash(utf8.encode(path)))] = handler;
  }

  int get openLinks => _links.length;

  /// The channel of [link], one of ours: a handler that starts a conversation
  /// takes it before it answers, so the first bytes after the answer have
  /// somewhere to go. It is closed with the link. Null when the link is gone.
  ///
  /// The other end sends a keepalive every two minutes; after [silence]
  /// without any packet the link is over, or what the channel holds open
  /// would outlive a computer that was switched off.
  RnsChannel? channelOf(RnsLink link, {Duration silence = const Duration(minutes: 5)}) {
    final id = _hex(link.linkId!);
    final s = _links[id];
    if (s == null) return null;
    final had = s.pipe.channel;
    if (had != null) return had;
    final c = s.pipe.openChannel();
    void due() {
      if (!identical(_links[id], s)) return;
      final left = silence.inMilliseconds -
          (DateTime.now().millisecondsSinceEpoch - s.pipe.lastMs);
      if (left <= 0) {
        closeLink(link);
      } else {
        s.silence = Timer(Duration(milliseconds: left), due);
      }
    }

    s.silence = Timer(silence, due);
    return c;
  }

  /// Close [link] and tell the other end.
  void closeLink(RnsLink link) {
    final s = _links[_hex(link.linkId!)];
    if (s == null) return;
    send(link
        .encrypt(Uint8List.fromList(link.linkId!),
            context: RnsContext.linkClose)
        .pack());
    _drop(_hex(link.linkId!));
  }

  void _drop(String id) {
    final s = _links.remove(id);
    if (s == null) return;
    s.silence?.cancel();
    s.pipe.channel?.close();
  }

  Future<bool> handlePacket(RnsPacket p, {int arrivalHwMtu = kRnsMtu}) async {
    if (p.packetType == RnsPacketType.linkRequest &&
        RnsCrypto.constantTimeEquals(p.destHash, destHash)) {
      await _accept(p, arrivalHwMtu);
      return true;
    }
    if (p.destType != RnsDestType.link) return false;
    final s = _links[_hex(p.destHash)];
    if (s == null) return false;
    if (s.link.status != RnsLinkStatus.active) {
      if (p.context == RnsContext.lrrtt) s.link.handleRtt(p);
      return true;
    }
    if (p.context == RnsContext.linkClose) {
      // Only the other end can encrypt the id of the link under its key.
      try {
        if (!_eqBytes(s.link.decrypt(p), s.link.linkId!)) return true;
      } catch (_) {
        return true;
      }
      _drop(_hex(p.destHash));
      return true;
    }
    if (p.context == RnsContext.keepalive) {
      s.pipe.lastMs = DateTime.now().millisecondsSinceEpoch;
      return true;
    }
    s.pipe.handle(p);
    return true;
  }

  /// Handshakes under way, by link id. The same LINKREQUEST often arrives
  /// twice (the LAN and a hub, ms apart), and the handshake awaits: a second
  /// copy that started its own made a second link under the same id, with
  /// other keys, and the asker's frames stopped decrypting ("Token HMAC was
  /// invalid"). The second copy waits for the first and sends its proof.
  final Map<String, Future<void>> _accepting = {};

  Future<void> _accept(RnsPacket request, int arrivalHwMtu) async {
    final id = _hex(RnsLink.linkIdFromRequest(request));
    final running = _accepting[id];
    if (running != null) {
      await running;
      final proof = _links[id]?.proof;
      if (proof != null) send(proof);
      return;
    }
    final f = _acceptOnce(id, request, arrivalHwMtu);
    _accepting[id] = f;
    try {
      await f;
    } finally {
      _accepting.remove(id);
    }
  }

  Future<void> _acceptOnce(String id, RnsPacket request, int arrivalHwMtu) async {
    final known = _links[id];
    if (known != null) {
      // The same LINKREQUEST on another interface: the cached proof, no new crypto.
      final proof = known.proof;
      if (proof != null) send(proof);
      return;
    }
    _sweep();
    if (_links.length >= maxLinks) {
      log?.call('requests: link refused, $maxLinks open');
      return;
    }
    try {
      final link = await RnsLink.responder(identity, request, arrivalHwMtu: arrivalHwMtu);
      final s = _ServerLink(link);
      s.pipe = _LinkPipe(
          link, send, (payload, ctx, id) => _onRequest(s, payload, id));
      _links[id] = s;
      final proof = (await link.buildProof()).pack();
      s.proof = proof;
      send(proof);
      log?.call('requests: link ${id.substring(0, 8)} accepted, proof sent');
    } catch (e) {
      log?.call('requests: accept failed: $e');
    }
  }

  void _sweep() {
    final now = DateTime.now().millisecondsSinceEpoch;
    for (final e in _links.entries.toList()) {
      if (now - e.value.pipe.lastMs > idle.inMilliseconds) _drop(e.key);
    }
  }

  /// Answer a large response with Reticulum's request id. A Python client
  /// takes only that; an XPRS client older than this change takes only the
  /// payload's own hash. Off until the fleet takes both (small answers go
  /// out under both ids already).
  static bool pythonRequestIds = false;

  Future<void> _onRequest(
      _ServerLink s, Uint8List packed, Uint8List? packetId) async {
    Object? decoded;
    try {
      decoded = msgpackDecode(packed);
    } catch (_) {
      return;
    }
    if (decoded is! List || decoded.length < 3) return;
    final pathHash = decoded[1];
    if (pathHash is! List<int>) return;
    final handler = _handlers[_hex(Uint8List.fromList(pathHash))];
    // Reticulum's id: the request packet's truncated hash (a Resource: the
    // payload's, the id this library has always used).
    final rid = RnsCrypto.truncatedHash(packed);
    final pyRid = packetId ?? rid;
    if (handler == null) {
      log?.call('requests: no handler for a path');
      return;
    }
    Object? answer;
    try {
      answer = await handler(decoded[2], s.link);
    } catch (e) {
      log?.call('requests: handler failed: $e');
      return;
    }
    final small = msgpackEncode([pyRid, answer]);
    if (small.length <= kRnsRequestInlineMax) {
      s.pipe.sendPayload(small, RnsContext.response);
      if (!_eqBytes(pyRid, rid)) {
        s.pipe.sendPayload(msgpackEncode([rid, answer]), RnsContext.response);
      }
      return;
    }
    final id = pythonRequestIds ? pyRid : rid;
    s.pipe.sendPayload(msgpackEncode([id, answer]), RnsContext.response,
        requestId: id);
  }
}

class _ServerLink {
  _ServerLink(this.link);
  final RnsLink link;
  late _LinkPipe pipe;
  Uint8List? proof;
  Timer? silence;
}

/// One link to a request server, any number of requests over it.
class RnsRequestClient {
  RnsRequestClient({
    required this.peer,
    required this.appName,
    required this.aspects,
    required this.send,
    this.nextHopForDest,
    this.hasPathForDest,
    this.awaitPathForDest,
    this.requestPath,
    this.nextHopMtuForDest,
    this.log,
  });

  final RnsIdentity peer;
  final String appName;
  final List<String> aspects;
  final void Function(Uint8List raw) send;
  final Uint8List? Function(Uint8List destHash)? nextHopForDest;
  final bool Function(Uint8List destHash)? hasPathForDest;

  /// Completes when the transport holds a path to [destHash], false after
  /// [within] (RnsTransportClient.awaitPath). What a path request waits on;
  /// without it the request is sent and nothing waits.
  final Future<bool> Function(Uint8List destHash, Duration within)?
      awaitPathForDest;
  final void Function(Uint8List destHash)? requestPath;
  final int Function(Uint8List destHash)? nextHopMtuForDest;
  final void Function(String msg)? log;

  RnsLink? _link;
  _LinkPipe? _pipe;
  Completer<bool>? _open;
  final Map<String, Completer<Object?>> _pending = {};
  Timer? _keepalive;

  /// The silence watches of the requests in flight ([request]'s `quiet`):
  /// every packet that arrives on the link counts as progress for each.
  final Set<StallWatch> _watches = {};

  bool get isOpen => _link?.status == RnsLinkStatus.active;
  Uint8List? get linkId => _link?.linkId;

  /// Open the link: find a path, handshake. True when it is up.
  Future<bool> open({Duration timeout = const Duration(seconds: 30)}) async {
    if (isOpen) return true;
    if (_open != null) return _open!.future;
    final done = _open = Completer<bool>();
    try {
      final link = await RnsLink.initiatorWithPath(peer, appName, aspects,
          nextHopForDest: nextHopForDest,
          hasPathForDest: hasPathForDest,
          requestPath: requestPath,
          nextHopMtuForDest: nextHopMtuForDest,
          awaitPathForDest: awaitPathForDest,
          pathWait: const Duration(seconds: 18));
      _link = link;
      _pipe = _LinkPipe(link, send, (payload, ctx, _) => _onResponse(payload, ctx));
      send(link.buildRequest().pack());
    } catch (e) {
      log?.call('requests: open failed: $e');
      _open = null;
      return false;
    }
    final t = Timer(timeout, () {
      if (done.isCompleted) return;
      final l = _link;
      log?.call('requests: no proof from ${_hex(l?.destHash ?? Uint8List(0)).padRight(8).substring(0, 8)} '
          'within ${timeout.inSeconds}s (path: ${l == null ? false : hasPathForDest?.call(l.destHash)})');
      done.complete(false);
    });
    final ok = await done.future;
    t.cancel();
    _open = null;
    if (ok) {
      _keepalive = Timer.periodic(const Duration(minutes: 2), (_) {
        final l = _link;
        if (l != null && isOpen) {
          send(l.keepalivePacket().pack()); // plaintext, as Reticulum
        }
      });
    }
    return ok;
  }

  /// The channel of the open link (RNS Channel): bytes both ways, whole and
  /// in order. Asked for by a request first, so the server has it too. Closed
  /// with the link; null while there is none.
  RnsChannel? get channel => isOpen ? _pipe?.openChannel() : null;

  /// Tell the server who we are (Reticulum's link identify): opens the link
  /// first. A request handler that serves per identity (LXMF's `/get`)
  /// answers only after this. False when the link did not come up.
  Future<bool> identify(RnsIdentity me) async {
    if (!isOpen && !await open()) return false;
    send((await _link!.identifyPacket(me)).pack());
    return true;
  }

  /// Send a request for [path] with [data]; its response data, or null on a
  /// timeout or a closed link.
  ///
  /// [quiet]: also null once the link has carried nothing for that long
  /// (noticed between one and two [quiet]s of silence) while the request
  /// waits. A large answer moves as a resource, packet after packet, and
  /// keeps the request alive up to [timeout]; a request or an answer lost
  /// on the way ends after [quiet] instead of [timeout], so the caller can
  /// ask again rather than wait minutes for nothing.
  Future<Object?> request(String path, Object? data,
      {Duration timeout = const Duration(seconds: 60), Duration? quiet}) async {
    if (!isOpen && !await open()) return null;
    final packed = msgpackEncode([
      DateTime.now().millisecondsSinceEpoch / 1000.0,
      RnsCrypto.truncatedHash(utf8.encode(path)),
      data,
    ]);
    final ridBytes = RnsCrypto.truncatedHash(packed);
    final rid = _hex(ridBytes);
    final c = Completer<Object?>();
    _pending[rid] = c;
    // A Reticulum server answers a one-packet request under the packet's
    // hash, this library's older servers under the payload's: wait for both.
    final pid = _pipe!.sendPayload(packed, RnsContext.request,
        requestId: ridBytes);
    final alias = pid == null ? null : _hex(pid);
    if (alias != null) _pending[alias] = c;
    final t = Timer(timeout, () {
      if (!c.isCompleted) c.complete(null);
    });
    StallWatch? w;
    if (quiet != null) {
      w = StallWatch(quiet, (_) {
        log?.call('requests: $path: nothing on the link for ${quiet.inSeconds}s, given up');
        if (!c.isCompleted) c.complete(null);
      })..start();
      _watches.add(w);
    }
    final r = await c.future;
    t.cancel();
    if (w != null) {
      w.stop();
      _watches.remove(w);
    }
    _pending.remove(rid);
    if (alias != null) _pending.remove(alias);
    return r;
  }

  Future<bool> handlePacket(RnsPacket p) async {
    final l = _link;
    if (l == null || p.destType != RnsDestType.link) return false;
    if (l.linkId == null || !RnsCrypto.constantTimeEquals(p.destHash, l.linkId!)) {
      return false;
    }
    if (l.status != RnsLinkStatus.active) {
      if (p.packetType == RnsPacketType.proof && p.context == RnsContext.lrproof) {
        final rtt = await l.handleProof(p);
        if (rtt != null) {
          send(rtt.pack());
          final o = _open;
          if (o != null && !o.isCompleted) o.complete(true);
        }
      }
      return true;
    }
    if (p.context == RnsContext.linkClose) {
      close(notify: false);
      return true;
    }
    for (final w in _watches) {
      w.progress();
    }
    _pipe?.handle(p);
    return true;
  }

  void _onResponse(Uint8List packed, int context) {
    Object? d;
    try {
      d = msgpackDecode(packed);
    } catch (_) {
      return;
    }
    if (d is! List || d.length < 2 || d[0] is! List<int>) return;
    final c = _pending[_hex(Uint8List.fromList(d[0] as List<int>))];
    if (c != null && !c.isCompleted) c.complete(d[1]);
  }

  void close({bool notify = true}) {
    _keepalive?.cancel();
    final l = _link;
    if (notify && l != null && isOpen) {
      send(l.encrypt(Uint8List.fromList(l.linkId!), context: RnsContext.linkClose).pack());
    }
    final ch = _pipe?.channel;
    _link = null;
    _pipe = null;
    ch?.close();
    for (final c in _pending.values) {
      if (!c.isCompleted) c.complete(null);
    }
    _pending.clear();
  }
}

bool _eqBytes(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}
