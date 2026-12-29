# webrtc_dart 0.25.3, our copy

From https://github.com/sjhorn/webrtc_dart (MIT, see LICENSE), used by
`lib/src/services/reticulum/direct_lanes_io.dart` for data channels only.
Changed here:

- `lib/src/sctp/association.dart`: the map `_receiveBuffer` is gone. Every
  received chunk was kept in it and nothing ever read it: a transfer held
  itself in memory whole (141 MB after 100 MB; 16 MB after 300 MB now).
- `lib/src/ice/ice_connection.dart`: a connection made by the other side's
  check is not called failed 15 s later because our own checks got no
  answer.
- the same file: a connectivity check is sent again until it is answered,
  for 12 s. It was sent once, so two devices behind routers of their own
  never met: the first packet each way finds the other router closed.
- the same file: the controlled side answers on the way the other side's
  data comes (`_follow`); the two could settle on different ones.
- the same file: the other side's check makes the pair of the socket it came
  in on, not the first pair with its address; and our own checks go on until
  one is answered. With cable and Wi-Fi at once, one connection in three was
  sent out on the network that did not reach the other device.
- the same file: a packet the system does not take yet waits
  (`_sendWaiting`) instead of being dropped. On Windows that was every
  second packet sent right after another, the handshake among them.
- the same file: a send the system refuses (no route to one of the other
  side's addresses) closes the Dart socket for good; it is opened again at
  the same port, and that address is left out (`_reopen`). It ended the ways
  to all the other addresses.
- `lib/src/transport/dtls_transport.dart`: the handshake is repeated until
  it is answered (`_keep`, `_later`), and a repeated record is taken once.
- `lib/src/sctp/association.dart`: how much may be on its way follows what
  the line delivers (`_model`, after BBR) instead of halving at every loss;
  a packet is sent again when one sent AFTER it arrived, not at every three
  acknowledgements (thirty copies of one lost packet on a 100 ms way); and
  sending again goes over a copy of the queue, which a SACK changes meanwhile.
- the detail log lines are compiled in only with `-DWEBRTC_LOG=true`
  (`kWebRtcLog`): each packet, and the key, was written out in hex first,
  130 of the 175 us a packet took.
- `lib/src/crypto/crypto_config.dart`: `CryptoConfig.custom`, a cipher of the
  host's own (ours is `aes_gcm_io.dart`).
- `lib/src/sctp/packet.dart`: CRC32c by table.
- `lib/src/dtls/certificate/certificate_generator.dart`: two casts, so it
  builds with pointycastle 3.9.1, the version the other packages use.
- Its tests, examples and development dependencies are not here.
