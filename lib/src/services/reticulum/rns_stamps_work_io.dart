import 'dart:isolate';

/// Runs [fn] on a new isolate.
Future<R> stampWork<R>(R Function() fn) => Isolate.run(fn);
