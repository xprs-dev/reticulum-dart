/*
 * The file plane: links that carry files, their encryption, the pieces and
 * their hashes, and the direct lanes, in an isolate of their own
 * (`rns-files`).
 *
 * It ran where the host's screen is drawn. A piece of a MiB was hashed and
 * decrypted there in one go: 150 ms on a computer, longer on a phone, about
 * eighty times a minute during a download (2026-12-27). Now the host's side
 * is [FileTransferNode] with a [FilePlane] set: it decides (who holds a
 * file, which pieces to ask of whom, what may be served) and hands packets
 * over; the plane does the work and talks to the transport isolate itself.
 * The host sees one message for a finished piece.
 *
 *   host (FileTransferNode, PieceSwarm, FileSource)
 *     | packet for a file link      ^ a piece, checked
 *     v                             |
 *   rns-files (FileTransferNode of its own, DirectLanes)
 *     | packets to send             | a path moved
 *     v                             |
 *   rns-transport
 */
import 'dart:async';
import 'dart:typed_data';

import '../reticulum/rns_identity.dart';
import '../reticulum/rns_transport_engine.dart';
import 'file_transfer.dart';
import 'piece_swarm.dart';
import 'serve_quota.dart';
import 'file_plane_stub.dart' if (dart.library.io) 'file_plane_io.dart' as impl;

/// What the plane asks of its host.
class FilePlaneHost {
  const FilePlaneHost({
    required this.identity,
    required this.transport,
    required this.source,
    required this.quota,
    required this.onPacket,
    this.requestPath,
    this.onServed,
    this.onDepositOffer,
    this.onDepositStore,
    this.onProgress,
    this.partialDir,
    this.direct = false,
    this.stun = const [],
    this.log,
    this.onLoad,
  });
  final RnsIdentity identity;
  final RnsTransportClient transport;

  /// What is served, read on the host's side: it knows where things are and
  /// who may have them.
  final FileSource source;
  final ServeQuota quota;

  /// A packet off a direct lane that is not about files.
  final void Function(Uint8List raw, String label) onPacket;
  final void Function(Uint8List destHash)? requestPath;
  final void Function(Uint8List fileHash, String requesterId)? onServed;
  final DepositVerdict Function(Uint8List sha, int size, String ext,
      String pubHex, String sigHex, String linkIdHex)? onDepositOffer;
  final void Function(
      Uint8List sha, Uint8List bytes, String originPubHex, int tier, String ext)?
      onDepositStore;

  /// A whole-file fetch moved; [total] 0 when it ended.
  final void Function(Uint8List fileHash, int received, int total)? onProgress;

  /// Where broken-off whole-file fetches are kept (FilePartialStore).
  final String? partialDir;

  /// Direct lanes on from the start, and who says how we are seen from
  /// outside ([DirectLanes]).
  final bool direct;
  final List<String> stun;
  final void Function(String)? log;

  /// At most once a minute, and only when it worked: how long, and what for.
  final void Function(FilePlaneLoad)? onLoad;
}

class FilePlaneLoad {
  const FilePlaneLoad(this.busyMs, this.inBytes, this.ranges, this.served);
  final int busyMs, inBytes, ranges, served;
}

abstract class FilePlane {
  /// Null where there are no isolates (the browser): the node does its work
  /// itself, as before.
  static Future<FilePlane?> spawn(FilePlaneHost host) => impl.spawnFilePlane(host);

  /// The plane has the link with this id (hex).
  bool owns(String linkId);

  /// A packet for one of its links, or a link request for our files.
  void packet(Uint8List raw, int arrivalHwMtu, {String? opens});

  /// A link to a holder, ready to be asked. [hashes]: the pieces' SHA-256;
  /// given, a piece comes checked ([pieceVerdict]).
  Future<SwarmPeer?> open(RnsIdentity holder, Uint8List fileHash, int pieceSize,
      {Uint8List? hashes});
  Future<({Uint8List bytes, int size})?> readRange(
      RnsIdentity holder, Uint8List fileHash, int offset, int length, int pieceSize);
  Future<Uint8List?> fetch(
      Uint8List fileHash, RnsIdentity holder, Duration timeout);
  Future<bool> deposit(Uint8List sha, Uint8List bytes, String ext, Uint8List pub,
      Uint8List sig, RnsIdentity host, Duration timeout);
  Future<Uint8List> sha256(Uint8List bytes);
  set direct(bool on);
  void close();

  /// What the plane found when it checked these bytes (the very object).
  static final Expando<bool> pieceVerdict = Expando<bool>();
}

/// A source asked across an isolate: even a whole file comes later.
abstract class LaterFileSource implements AsyncRangedFileSource {
  Future<Uint8List?> readLater(Uint8List fileHash, int fromSegment);
}
