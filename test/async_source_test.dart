/*
 * A source whose bytes come back later (AsyncRangedFileSource): an archive
 * decoded in a worker isolate. The serve session answers GET_HAVE and
 * GET_RANGE when the read completes, through FileServeSession.sendLater, and
 * the piece swarm assembles the file exactly as from a synchronous source.
 * A CompositeFileSource reaches such a child too.
 */
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:test/test.dart';
import 'package:reticulum/reticulum.dart';

class _Loop {
  late FileTransferNode node;
  final List<RnsPacket> _inbox = [];
  bool _pumping = false;

  void deliver(Uint8List raw) {
    final p = RnsPacket.parse(raw);
    if (p == null) return;
    _inbox.add(p);
    _pump();
  }

  Future<void> _pump() async {
    if (_pumping) return;
    _pumping = true;
    while (_inbox.isNotEmpty) {
      final p = _inbox.removeAt(0);
      try {
        await node.handlePacket(p);
      } catch (_) {/* a wrong-peer packet is ignored, as on the wire */}
    }
    _pumping = false;
  }
}

Uint8List _bytes(int n, {int seed = 1}) {
  final out = Uint8List(n);
  var x = (seed * 2654435761) & 0xffffffff;
  for (var i = 0; i < n; i++) {
    x = (1103515245 * x + 12345) & 0x7fffffff;
    out[i] = (x >> 16) & 0xff;
  }
  return out;
}

Uint8List _sha(Uint8List b) =>
    Uint8List.fromList(crypto.sha256.convert(b).bytes);

bool _same(Uint8List a, Uint8List b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

/// Holds [file] but answers only after a delay, never synchronously.
class _SlowSource implements AsyncRangedFileSource {
  _SlowSource(this.file) : hash = _sha(file);
  final Uint8List file;
  final Uint8List hash;
  int reads = 0;

  @override
  Uint8List? read(Uint8List fileHash) => null; // no whole-file reads

  @override
  Future<Uint8List?> readRangeAsync(
      Uint8List fileHash, int offset, int length) async {
    await Future<void>.delayed(const Duration(milliseconds: 5));
    if (!_same(fileHash, hash) || offset >= file.length) return null;
    reads++;
    final end = offset + length > file.length ? file.length : offset + length;
    return Uint8List.sublistView(file, offset, end);
  }

  @override
  Future<PieceMask?> pieceMaskAsync(Uint8List fileHash, int pieceSize) async {
    await Future<void>.delayed(const Duration(milliseconds: 5));
    if (!_same(fileHash, hash)) return null;
    return PieceMask.full(file.length, pieceSize);
  }
}

void main() {
  const pieceSize = 64 * 1024;

  Future<Uint8List?> fetchFrom(FileSource src, Uint8List file) async {
    final fetchId = await RnsIdentity.generate();
    final provId = await RnsIdentity.generate();
    final f = _Loop(), p = _Loop();
    p.node = FileTransferNode(
        identity: provId, source: src, send: (raw) => f.deliver(raw));
    f.node = FileTransferNode(
        identity: fetchId,
        source: const EmptyFileSource(),
        send: (raw) => p.deliver(raw));
    final hashes = <Uint8List>[
      for (var o = 0; o < file.length; o += pieceSize)
        _sha(Uint8List.sublistView(file, o,
            o + pieceSize > file.length ? file.length : o + pieceSize)),
    ];
    return f.node.fetchFilePieces(
      fileHash: _sha(file),
      size: file.length,
      pieceSize: pieceSize,
      pieceHashes: hashes,
      providers: [RnsIdentity.fromPublicKey(provId.getPublicKey())],
      timeout: const Duration(minutes: 2),
    );
  }

  test('a file is fetched in pieces from a source that answers later',
      () async {
    final file = _bytes(5 * pieceSize + 1234, seed: 3);
    final src = _SlowSource(file);
    final got = await fetchFrom(src, file);
    expect(got, isNotNull);
    expect(_sha(got!), _sha(file));
    expect(src.reads, greaterThanOrEqualTo(6));
  }, timeout: const Timeout(Duration(minutes: 3)));

  test('a composite source reaches a child that answers later', () async {
    final file = _bytes(3 * pieceSize, seed: 9);
    final slow = _SlowSource(file);
    final src = CompositeFileSource([MemoryFileSource(), slow]);
    final got = await fetchFrom(src, file);
    expect(got, isNotNull);
    expect(_sha(got!), _sha(file));
    expect(slow.reads, greaterThanOrEqualTo(3));
  }, timeout: const Timeout(Duration(minutes: 3)));
}
