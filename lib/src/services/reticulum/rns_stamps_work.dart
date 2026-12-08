/*
 * Where stamp generation runs: its own isolate natively, inline on the web
 * (no isolates there). The search is pure and synchronous either way.
 */
export 'rns_stamps_work_web.dart' if (dart.library.io) 'rns_stamps_work_io.dart';
