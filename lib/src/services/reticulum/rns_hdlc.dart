/*
 * HDLC framing for the RNS TCP/serial interfaces (RNS 1.3.5 — TCPInterface.py).
 *
 *   FLAG=0x7E delimits frames; ESC=0x7D with ESC_MASK=0x20 byte-stuffs any FLAG
 *   or ESC inside the payload. On the wire each packet is FLAG + escape(p) + FLAG.
 *
 * [RnsHdlcDeframer] is a stateful byte-stream consumer: a single RNS packet can
 * arrive split across several TCP reads, and several packets can arrive in one
 * read, so framing must be tracked incrementally.
 */
import 'dart:typed_data';

import 'rns_packet.dart' show kRnsLinkMtuMax;

const int kHdlcFlag = 0x7E;
const int kHdlcEsc = 0x7D;
const int kHdlcEscMask = 0x20;

/// Wrap a raw packet for the wire: FLAG + escaped(payload) + FLAG.
Uint8List hdlcFrame(Uint8List payload) {
  var extra = 0;
  for (var i = 0; i < payload.length; i++) {
    final b = payload[i];
    if (b == kHdlcEsc || b == kHdlcFlag) extra++;
  }
  final out = Uint8List(payload.length + extra + 2);
  out[0] = kHdlcFlag;
  if (extra == 0) {
    out.setRange(1, 1 + payload.length, payload);
  } else {
    var o = 1;
    for (var i = 0; i < payload.length; i++) {
      final b = payload[i];
      if (b == kHdlcEsc || b == kHdlcFlag) {
        out[o++] = kHdlcEsc;
        out[o++] = b ^ kHdlcEscMask;
      } else {
        out[o++] = b;
      }
    }
  }
  out[out.length - 1] = kHdlcFlag;
  return out;
}

/// Incremental HDLC deframer. Feed it bytes; it returns any completed frames.
class RnsHdlcDeframer {
  final int maxFrameBytes;
  bool _inFrame = false;
  bool _escaping = false;
  final BytesBuilder _buf = BytesBuilder();

  // Allow margin above the largest negotiable link MTU so a max-size packet
  // survives HDLC byte-stuffing (worst case ~2x) on the wire.
  RnsHdlcDeframer({this.maxFrameBytes = 2 * kRnsLinkMtuMax});

  /// Consume [chunk]; return zero or more complete, de-escaped frames. What
  /// lies between two special bytes is copied in one piece.
  List<Uint8List> feed(List<int> chunk) {
    final frames = <Uint8List>[];
    final c = chunk is Uint8List ? chunk : Uint8List.fromList(chunk);
    var i = 0;
    while (i < c.length) {
      final byte = c[i];
      if (byte == kHdlcFlag) {
        if (_inFrame && _buf.length > 0) {
          frames.add(_buf.toBytes());
        }
        _buf.clear();
        _inFrame = true;
        _escaping = false;
        i++;
        continue;
      }
      if (!_inFrame) {
        i++;
        continue;
      }
      if (_escaping) {
        _buf.addByte(byte ^ kHdlcEscMask);
        _escaping = false;
        i++;
      } else if (byte == kHdlcEsc) {
        _escaping = true;
        i++;
      } else {
        var e = i + 1;
        while (e < c.length && c[e] != kHdlcFlag && c[e] != kHdlcEsc) {
          e++;
        }
        _buf.add(Uint8List.sublistView(c, i, e));
        i = e;
      }
      if (_buf.length > maxFrameBytes) {
        // Overlong frame: abandon it and resync on the next FLAG.
        _inFrame = false;
        _escaping = false;
        _buf.clear();
      }
    }
    return frames;
  }
}
