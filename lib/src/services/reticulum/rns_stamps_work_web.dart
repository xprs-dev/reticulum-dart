/// Runs [fn] here: the web has no isolates.
Future<R> stampWork<R>(R Function() fn) async => fn();
