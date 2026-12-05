/*
 * The media archive compacts itself.
 *
 * It was opened with compaction off, so every small write stayed in the file:
 * a station's media.zx reached 7.8 GB holding 195 MB of files (91,612 commits,
 * mostly download counts, sources and folder listings). Now the file stays
 * near the size of what it holds however many small writes go by.
 */
import 'dart:io';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:reticulum/reticulum.dart';

void main() {
  late Directory dir;
  setUp(() => dir = Directory.systemTemp.createTempSync('media_compact_'));
  tearDown(() => dir.deleteSync(recursive: true));

  test('thousands of small writes do not grow the file without bound', () {
    final archive = MediaArchive.forDirectory(dir.path);
    final data = Uint8List.fromList(List.generate(200000, (i) => i * 13 & 0xff));
    final token = archive.putBytes(data, 'jpg', name: 'photo.jpg');
    final file = File('${dir.path}/media.zx');

    // What made the 7.8 GB: a count per serve, a source per claim.
    for (var i = 0; i < 3000; i++) {
      archive.incrementDownloads(token);
      if (i % 10 == 0) archive.addSource(token, 'callsign', 'X3T${i % 50}');
    }
    final size = file.lengthSync();
    archive.close();

    // Without compaction this is tens of MB (each commit rewrites pages);
    // compacted, it stays within a few times the 200 kB it holds.
    expect(size, lessThan(4 << 20), reason: 'media.zx is $size bytes');
    final again = MediaArchive.forDirectory(dir.path);
    expect(again.sizeOf(token), data.length);
    again.close();
  });
}
