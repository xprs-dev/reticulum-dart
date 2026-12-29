/*
 * A direct lane between two devices that meet through a hub: a WebRTC data
 * channel, set up with two small messages over a Reticulum link both already
 * have, and then one more Reticulum interface on each side. The hub carries
 * the setting up and nothing after it.
 *
 * Nothing above changes: links, files and their checks run over it as over
 * any interface. It ranks as a private pipe (speed 4, like Wi-Fi Direct), so
 * a path heard on it wins, and when it closes the hub is there again.
 *
 *   A (wants the file)                        B (has it)
 *   offer(id)            -- signal over link -->  answer(id, signal)
 *   accept(id, signal)   <-- signal over link --
 *   up                   <====== direct ======>   up: B announces itself on it
 *
 * A lane is trusted no more than a stranger's hub: what runs over it is
 * Reticulum, encrypted and signed between its ends as everywhere, and the
 * WebRTC library does not check the certificate it is shown against the
 * fingerprint of the signal. Nothing may rely on DTLS having proved who is
 * there.
 *
 * The two learn each other's IP addresses, which a hub does not tell: the
 * host decides whether there are lanes at all.
 *
 * The signal is one small packet (a link through a hub may carry no more
 * than 431 bytes), so it holds what WebRTC needs and not its text:
 *   version(1) ufrag(len+) pwd(len+) fingerprint(32)
 *   then per candidate: kind(1: bit 0 IPv6, bit 1 seen from outside)
 *   address(4 or 16) port(2)
 */
import 'dart:typed_data';

import 'rns_packet.dart';
import 'rns_transport.dart';
import 'direct_lanes_stub.dart' if (dart.library.io) 'direct_lanes_io.dart'
    as impl;

/// What a lane tells its owner.
class DirectLaneEvents {
  const DirectLaneEvents(
      {required this.onUp, required this.onDown, required this.onPacket});

  /// The lane is open; [offered]: this side asked for it. The interface is
  /// to be registered with the transport now.
  final void Function(RnsInterface lane, bool offered) onUp;
  final void Function(RnsInterface lane) onDown;

  /// What the other side said, of its own ([directLaneCarries]).
  final void Function(Uint8List raw, String label) onPacket;
}

/// A lane is between two devices: the announces one of them heard from
/// others, and questions for a path to others, are the hubs' business. Let
/// in, two desktops learned each other's hundreds of paths, and messages to
/// strangers went over the lane and got lost (bench, 2026-12-27).
bool directLaneCarries(RnsPacket p) =>
    !(p.packetType == RnsPacketType.announce && p.hops > 0) &&
    !(p.destType == RnsDestType.plain && p.context == RnsContext.none);

abstract class DirectLanes {
  /// Null where there are none (the browser).
  static DirectLanes? create(DirectLaneEvents events,
          {List<String> stun = const [], void Function(String)? log}) =>
      impl.createDirectLanes(events, stun, log);

  /// The label of lane [id]'s interface.
  static String labelOf(String id) => 'direct:$id';

  /// How many may be open or opening at once.
  static int most = 8;

  /// How long a lane has to come up once both sides know each other, and how
  /// long one stays without traffic.
  static Duration upWithin = const Duration(seconds: 20);

  /// How long the answer to an offer is waited for. It comes over the link
  /// whose traffic the lane is to take away, behind all of it.
  static Duration get answerWithin => upWithin * 2;
  static Duration idle = const Duration(minutes: 2);

  /// Starts lane [id]; the signal for the other side, or null.
  Future<Uint8List?> offer(String id);

  /// The other side offered lane [id]: the signal to answer with, or null.
  Future<Uint8List?> answer(String id, Uint8List offer);

  /// The other side answered. True when the lane is up.
  Future<bool> accept(String id, Uint8List answer);

  int get open;

  /// Nothing comes over the lane with this label any more: closed.
  void drop(String label);
  void close();
}

/// The signal, written and read.
class DirectSignal {
  DirectSignal(this.ufrag, this.pwd, this.fingerprint, this.candidates);
  final String ufrag, pwd;
  final Uint8List fingerprint; // SHA-256 of the certificate
  final List<DirectCandidate> candidates;

  static const int version = 1;

  /// So many fit the smallest link.
  static const int mostCandidates = 12;

  Uint8List encode() {
    final b = BytesBuilder()..addByte(version);
    for (final s in [ufrag, pwd]) {
      b
        ..addByte(s.length)
        ..add(s.codeUnits);
    }
    b.add(fingerprint);
    for (final c in candidates.take(mostCandidates)) {
      b
        ..addByte((c.address.length == 16 ? 1 : 0) | (c.outside ? 2 : 0))
        ..add(c.address)
        ..addByte(c.port >> 8)
        ..addByte(c.port & 0xFF);
    }
    return b.toBytes();
  }

  static DirectSignal? decode(Uint8List b) {
    try {
      if (b[0] != version) return null;
      var o = 1;
      String word() {
        final n = b[o++];
        final s = String.fromCharCodes(b, o, o + n);
        o += n;
        // It goes into a text of lines: nothing but what ICE allows.
        if (!RegExp(r'^[A-Za-z0-9+/]{4,64}$').hasMatch(s)) {
          throw const FormatException();
        }
        return s;
      }

      final ufrag = word(), pwd = word();
      final fp = Uint8List.fromList(b.sublist(o, o + 32));
      o += 32;
      final cs = <DirectCandidate>[];
      while (o < b.length && cs.length < mostCandidates) {
        final k = b[o++], n = k & 1 == 1 ? 16 : 4;
        final a = Uint8List.fromList(b.sublist(o, o + n));
        o += n;
        cs.add(DirectCandidate(a, b[o] << 8 | b[o + 1], outside: k & 2 != 0));
        o += 2;
      }
      // Nowhere to send to: no use.
      return cs.isEmpty ? null : DirectSignal(ufrag, pwd, fp, cs);
    } catch (_) {
      return null; // cut short, or not one
    }
  }
}

class DirectCandidate {
  DirectCandidate(this.address, this.port, {this.outside = false});
  final Uint8List address; // 4 or 16 bytes
  final int port;

  /// How a server out there saw us (the router's address), not our own.
  final bool outside;
}
