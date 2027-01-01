/// Diagnosis only (branch stall-diag-0101): says each operation that held its
/// isolate [minMs] or more, with who asked for it. Never on main.
class DiagOps {
  static void Function(String line)? sink;
  static int minMs = 10;

  static T time<T>(String what, T Function() f) {
    final out = sink;
    if (out == null) return f();
    final sw = Stopwatch()..start();
    try {
      return f();
    } finally {
      if (sw.elapsedMilliseconds >= minMs) {
        out('diag: $what ${sw.elapsedMilliseconds}ms by ${caller()}');
      }
    }
  }

  static final RegExp _frame = RegExp(r'^#\d+\s+(.+?) \((.+?)\)$');

  static String caller() {
    final out = <String>[];
    for (final line in '${StackTrace.current}'.split('\n')) {
      final m = _frame.firstMatch(line.trim());
      if (m == null) continue;
      final where = m.group(2)!;
      if (where.startsWith('dart:') ||
          where.contains('diag_ops.dart') ||
          where.contains('xprs_crypto.dart') ||
          where.contains('stall_watch.dart')) {
        continue;
      }
      out.add('${m.group(1)} (${where.split('/').last})');
      if (out.length == 6) break;
    }
    return out.join(' < ');
  }
}
