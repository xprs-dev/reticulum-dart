# Reusable code in reticulum-dart

Pieces worth reusing before writing new code. Keep this list current.

## Storage (zxdb)

- `openDb(path, {durable})` — `lib/src/util/db_opener.dart`. Every store opens
  through it: `:memory:` goes to `dbMemoryOpener`, anything else to the
  host-injectable `dbOpener` (XPRS core sets it to `openStoreDb`, which applies
  the profile's store secret). Never call `ZxSqlDb.open` directly in a store.
- `ZxSqlDb.transaction(fn)` — one commit for a batch; nested calls join the
  outer one. Each autocommit costs a generation (KBs of file, ms of time), so
  frequent writers batch (see `ServeStats`' buffered counters).
- `ZxSqlDb.textIndex(name, fields)` — full-text search (BM25) kept in the
  caller's transaction; used by `RelayEventStore` (`events`) and
  `MediaArchive` (`media`). Replaces SQLite FTS5.
- `MediaArchive.partsOf(db, key)` — a held file's bytes, one 256 KiB piece at
  a time, for workers that copy a large file out (XPRS core's
  `folder_export_io`) without putting it all on the heap.
- `RelayEventStore._vk` pattern — an indexed column holding the value, or
  `h:` + SHA-256 when the value is longer than an index key may be.


## Requests over a link, gateways, the browser build (2026-11-10)

- **`RnsRequestServer` / `RnsRequestClient`** (`rns_request.dart`): RNS
  `Link.request` both sides. The server accepts links on one destination and
  answers by path (`register(path, handler)`); the client keeps one link and
  sends any number of requests, matching responses by request id. Anything
  past one packet rides a Resource, both ways, one at a time per link. Use it
  for any "call a service on a station" over Reticulum instead of a new
  framing (the relay node and the file node predate it). `request(...,
  quiet:)` also gives up after that long with nothing arriving on the link
  (a `StallWatch` fed by each packet), so a lost request or answer ends in
  seconds while a large Resource keeps going up to `timeout`; the browser's
  `api` uses 20 s under a 5 min ceiling.
- **`RnsChannel`** (`rns_channel.dart`): bytes both ways over a link, whole
  and in order, for as long as it is open (RNS Channel and Buffer, checked
  against Python). For a conversation or a stream of unknown length; a thing
  of known size is a Resource. The client: `open()`, set
  `client.channel!.onData`, then a `request` that starts the service; the
  handler takes `server.channelOf(link)` before it answers. `settled(within)`
  before closing the link, or the last words are lost.
- **`RnsFrameInterface`** (`rns_frame_interface.dart`): one packet per frame
  over anything message-shaped (a WebSocket), no dart:io; `quiet: true` keeps
  the announce flood and everything sent "on all" off it.
- **`RnsGatewayClient`** (`rns_gateway_client.dart`): a leaf node behind one
  frame interface: learns paths from the gateway's answers, hands out request
  clients. The browser build and `server/tool/gateway_probe.dart` both use it.
  `awaitPath(dest, within)` is its "the path arrived" event (woken by the
  transport's `onPathChanged`, one-shot deadline); any client node that hands
  `RnsLink.ensurePath` a `requestPath` must hand it an `awaitPathForDest`
  too, or the link leaves before the answer with no next hop (2026-12-11).
- **`RnsInterface.quiet`**: an interface that gets only what is addressed to
  it (its links, answers to its path requests).
- **The browser build**: `web/rns_browser.dart`, compiled by
  `tool/build_rns_js.sh` into `build/rns.js` (`XprsRns`: connect, resolve,
  open, prove, api, close). Import only platform-neutral files there (never
  `reticulum.dart`, which pulls dart:io). `RnsCrypto.ed25519Verify` verifies
  inline on the web (no isolates there); `test/web_crypto_test.dart` checks
  the crypto compiled to JavaScript, in Chromium (`-p chrome`, with
  `CHROME_EXECUTABLE=/usr/bin/chromium`).
- **`xprsVerifyStationProof(partsJson, call, nonce)`**
  (`util/xprs_station_proof.dart`): what a browser checks of a station's
  `/xprs/prove` answer, plain Dart so the VM tests it and the core's station
  test feeds it a real proof. It reads no wire: it takes the two wires as
  a codec read them (`{link, identity: {f, k, nick, signed, sig}, session:
  {f, m, signed, sig}}`; the page's xpParse/xpCanon, the core's
  XprsPacket/xprsSignedText) and checks the key and the signatures. There
  are two packet codecs, Dart and the page's; never a third here.

## File sources (2026-11-30)

- **`RangedFileSource`** (`files/file_transfer.dart`): a source that serves a
  range and says which pieces it holds, synchronously (a disk folder, the
  media store). A partial holder seeds through it.
- **`AsyncRangedFileSource`**: the same answered later (`readRangeAsync`,
  `pieceMaskAsync`), for bytes read in a worker isolate (a zx collection). A
  `FileServeSession` with `sendLater` (set by `FileTransferNode`) answers
  GET_HAVE and GET_RANGE when the read completes; a whole-file `read` may be
  null, so fetchers use pieces. `test/async_source_test.dart`.
- **`CompositeFileSource`**: several sources under one, first hit wins; it is
  both kinds, so an async child is reached and sync children answer first.

## Path discovery for others — `RnsTransport._discoverFor` / `_answerWaiters`

A transport node asked for a path it does not know asks on (every other
data-carrying interface; never back, never onto an edge radio or a quiet
client), at most once per 20 s per destination, keeps the asker for 30 s, and
answers it from the same hook that records a learned path (`onPathChanged`
sites). Own destinations (`_own`, filled by `sendAnnounce`) are never asked on.
The pattern — remember who waits, answer on the event that resolves it, bound
both maps — fits any request a node relays for others.

## Stamps (Reticulum 1.6) — `RnsStamps` (`rns_stamps.dart`)

- `RnsStamps.generate(material, cost)` finds a stamp off the UI isolate
  (`stampWork`: `Isolate.run` on io, inline on the web); `valid` / `value`
  check one. Costs are Python's fixed point (`costToFp`, `targetFromFp`).
- `PrefixSha256(prefix, suffixLength)`: SHA-256 of a fixed prefix plus a
  short changing tail, with the prefix's blocks hashed once (midstate). Use it
  for any brute-force search over a constant header.
- Materials: `destinationMaterial` (announce), `pathRequestMaterial`; the
  announce block is `extPayload(stamp, linkCost)`, read back by
  `announceStamp` (`rns_announce.dart`).
- Vectors come from Python itself: `tool/stamp_vectors.py` →
  `test/fixtures/stamps_rns_1_6_2.json`.
- Stamped link keys: `generateStampedKey(material, cost)` (`rns_stamped_key.dart`)
  walks private keys by 8 with x-only Montgomery differential additions
  (~54 µs a key against a full X25519 each); `RnsStamps.linkCostOf(dest)`
  recalls what a destination announced. `tool/interop_python/` checks the
  stamped forms against a live Python node.
- Requests (`rns_request.dart`): a one-packet request's id is Reticulum's
  (truncated packet hash, `_LinkPipe.sendPayload` returns it); small answers
  go under both ids, large ones by `RnsRequestServer.pythonRequestIds`.
  Resources carry `requestId` / `isRequest` / `isResponse` and may
  `compress` (bz2); the receiver decompresses and takes metadata off.

## NIP-49: a private key sealed under a password (2026-12-25)

`Nip49` (`lib/src/util/nostr_nip49.dart`): `seal`, `open` with a list of passwords to try, `spend`. scrypt and XChaCha20-Poly1305, checked against the example of the NIP. Slow and 64 MB by design: call it off the isolate that serves people.

## Not doing it again, and resting (2026-12-27)

- **`LxmfRouter.onProved`** (`services/reticulum/lxmf/lxmf_router.dart`): the
  recipient proved a message that left as one packet. Stop sending it again.
- **`DhtNode.takesPart` / `asksAround`, `FileTransferNode.expectCallers`**: a
  node that rests from the file directory, and the door it still opens for
  somebody it told to come.

## Direct lanes (2026-12-27)

`lib/src/services/reticulum/direct_lanes.dart`: two devices that meet through
a hub get a private pipe (WebRTC data channel, our copy of `webrtc_dart` in
`third_party/`, see its CHANGES.md). It is an `RnsInterface` of speed 4; the
host adds it to its transport on `onUp` and removes it on `onDown`.
`test/direct_lanes_test.dart` shows the whole wiring in one page.

## Crypto off the thread that draws

- **`RnsCrypto.xprsPrime(d, pub)`** (`rns_crypto.dart`): the long-term secret
  between our key and a peer, worked out once on the crypto worker and put in the
  cache of `XprsCrypto`. Await it before `npdEncode`, `npdDecode`, `encryptFor` or
  `decryptFrom`. Two callers for one peer wait for one multiplication; `shed: true`
  gives way for strangers when the worker is busy.
