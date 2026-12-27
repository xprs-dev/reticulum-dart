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
- `lib/src/dtls/certificate/certificate_generator.dart`: two casts, so it
  builds with pointycastle 3.9.1, the version the other packages use.
- Its tests, examples and development dependencies are not here.
