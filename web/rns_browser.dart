// Reticulum in the browser (portal/docs/plan-browser-reticulum.md): this file
// compiles to rns.js (tool/build_rns_js.sh) and puts one object on the page,
// `XprsRns`, with Promise-returning calls:
//
//   connect(url)            the gateway (wss://.../rns); its hello, as JSON
//   resolve(call)           what the gateway knows of a station, as JSON
//   open(rnsPublicKeyHex)   a link to that station's xprs/wapp destination; true/false
//   prove(nonce)            the station's signed {session, identity, link}, as JSON
//   api(method, path, queryJson, body)  one API call over the link:
//                           {status, type, body: Uint8Array, headers: JSON}
//                           a sixth argument, request headers as JSON
//                           ({"Range":"bytes=0-99"}), goes with it as `h`
//   drop(name)              closes the named link
//   close()
//
// open, prove and api take an optional last argument, a NAME (a callsign):
// then the link is that station's and kept beside the others, so a page can
// talk to several stations through one gateway at once (a person's mail is
// held by several archivers, XPRS.md 9.12). Without it they act on the one
// unnamed link, which a new open() replaces, as before.
//
// Only platform-neutral parts of reticulum-dart are imported (no dart:io).
import 'dart:async';
import 'dart:convert';
import 'dart:js_interop';
import 'dart:js_interop_unsafe';
import 'dart:typed_data';

import 'package:reticulum/src/services/reticulum/rns_gateway_client.dart';
import 'package:reticulum/src/services/reticulum/rns_identity.dart';
import 'package:reticulum/src/services/reticulum/rns_request.dart';
import 'package:reticulum/src/util/xprs_station_proof.dart';
import 'package:web_socket_channel/web_socket_channel.dart';

WebSocketChannel? _ws;
RnsGatewayClient? _gw;
RnsRequestClient? _link;
final Map<String, RnsRequestClient> _links = {};
RnsRequestClient? _linkOf(String? name) => name == null ? _link : _links[name];
final _control = StreamController<Map<String, dynamic>>.broadcast();
final List<String> _logs = [];
void _log(String m) {
  _logs.add(m);
  if (_logs.length > 200) _logs.removeAt(0);
}

Future<Map<String, dynamic>> _ask(Map<String, Object?> j) async {
  final f = _control.stream.first;
  _ws!.sink.add(jsonEncode(j));
  return f.timeout(const Duration(seconds: 15));
}

Future<String> _connect(String url) async {
  await _close();
  final ws = WebSocketChannel.connect(Uri.parse(url));
  await ws.ready;
  _ws = ws;
  final gw = _gw = RnsGatewayClient((f) => ws.sink.add(f), log: _log);
  void frame(Uint8List b) {
    gw.onFrame(b).catchError((Object e, StackTrace st) {
      _log('frame failed: $e\n$st');
    });
  }
  ws.stream.listen((m) {
    if (m is List<int>) {
      frame(Uint8List.fromList(m));
    } else if (m is ByteBuffer) {
      frame(m.asUint8List());
    } else if (m is String) {
      try {
        _control.add(jsonDecode(m) as Map<String, dynamic>);
      } catch (_) {}
    }
  }, onDone: () {
    _link = null;
    _links.clear();
  }, onError: (_) {});
  return jsonEncode(await _ask({'op': 'hello'}));
}

Future<String> _resolve(String call) async =>
    jsonEncode(await _ask({'op': 'resolve', 'call': call}));

Future<bool> _open(String pubHex, [String? name]) async {
  final gw = _gw;
  if (gw == null || pubHex.length != 128) return false;
  final pub = Uint8List.fromList(List.generate(
      64, (i) => int.parse(pubHex.substring(2 * i, 2 * i + 2), radix: 16)));
  final old = _linkOf(name);
  if (old != null) gw.drop(old);
  final c = gw.client(RnsIdentity.fromPublicKey(pub));
  if (name == null) {
    _link = c;
  } else {
    _links[name] = c;
  }
  return c.open();
}

void _drop(String name) {
  final c = _links.remove(name), g = _gw;
  if (c != null && g != null) g.drop(c);
}

Future<String> _prove(String nonce, [String? name]) async {
  final c = _linkOf(name);
  if (c == null) return 'null';
  final r = await c.request('/xprs/prove', nonce, timeout: const Duration(seconds: 30));
  final hex = c.linkId?.map((x) => x.toRadixString(16).padLeft(2, '0')).join() ?? '';
  return jsonEncode({if (r is Map) ...r.map((k, v) => MapEntry('$k', v)), 'link': hex});
}

Future<JSObject> _api(String method, String path, String queryJson, JSAny? body,
    [String? name, String? headersJson]) async {
  final c = _linkOf(name);
  final out = JSObject();
  void set(String k, JSAny? v) => out.setProperty(k.toJS, v);
  if (c == null) {
    set('status', 0.toJS);
    return out;
  }
  Object? b;
  if (body != null && body.isA<JSString>()) b = (body as JSString).toDart;
  if (body != null && body.isA<JSUint8Array>()) b = (body as JSUint8Array).toDart;
  var q = <String, String>{};
  try {
    q = (jsonDecode(queryJson.isEmpty ? '{}' : queryJson) as Map)
        .map((k, v) => MapEntry('$k', '$v'));
  } catch (_) {}
  // Request headers the station reads (`Range` on a file, web_chat_rns.dart).
  var h = <String, String>{};
  try {
    if (headersJson != null && headersJson.isNotEmpty) {
      h = (jsonDecode(headersJson) as Map).map((k, v) => MapEntry('$k', '$v'));
    }
  } catch (_) {}
  final r = await c.request(
      '/xprs/api', {'m': method, 'p': path, 'q': q, if (b != null) 'b': b, if (h.isNotEmpty) 'h': h},
      // A large file moves for minutes, packet after packet; a request or
      // answer lost on the way is given up after 20 s of silence, so the
      // page asks again (its shell re-reaches on status 0) instead of
      // holding every call behind it for five minutes.
      timeout: const Duration(minutes: 5),
      quiet: const Duration(seconds: 20));
  if (r is! Map) {
    set('status', 0.toJS);
    return out;
  }
  final rb = r['b'];
  set('status', ((r['s'] as num?) ?? 0).toInt().toJS);
  set('type', '${r['t'] ?? ''}'.toJS);
  set('body', (rb is List<int> ? Uint8List.fromList(rb) : Uint8List(0)).toJS);
  set('headers', jsonEncode(r['h'] ?? {}).toJS);
  return out;
}

Future<void> _close() async {
  final g = _gw, l = _link;
  if (g != null && l != null) g.drop(l);
  if (g != null) {
    for (final c in _links.values) {
      g.drop(c);
    }
  }
  _links.clear();
  _link = null;
  _gw = null;
  await _ws?.sink.close();
  _ws = null;
}

@JS('XprsRns')
external set _xprsRns(JSObject v);

void main() {
  final o = JSObject();
  o.setProperty('connect'.toJS, ((JSString u) => _connect(u.toDart).then((s) => s.toJS).toJS).toJS);
  o.setProperty('resolve'.toJS, ((JSString c) => _resolve(c.toDart).then((s) => s.toJS).toJS).toJS);
  o.setProperty('open'.toJS,
      ((JSString k, [JSString? n]) => _open(k.toDart, n?.toDart).then((b) => b.toJS).toJS).toJS);
  o.setProperty('prove'.toJS,
      ((JSString x, [JSString? n]) => _prove(x.toDart, n?.toDart).then((s) => s.toJS).toJS).toJS);
  o.setProperty('drop'.toJS, ((JSString n) => _drop(n.toDart)).toJS);
  o.setProperty('api'.toJS,
      ((JSString m, JSString p, JSString q, JSAny? b, [JSString? n, JSString? h]) =>
          _api(m.toDart, p.toDart, q.toDart, b, n?.toDart, h?.toDart).toJS).toJS);
  o.setProperty('close'.toJS, (() => _close().toJS).toJS);
  o.setProperty('logs'.toJS, (() => _logs.join('\n').toJS).toJS);
  o.setProperty('verify'.toJS,
      ((JSString p, JSString c, JSString n) => xprsVerifyStationProof(p.toDart, c.toDart, n.toDart).toJS).toJS);
  _xprsRns = o;
}
