# Against Python Reticulum

Checks this library against a real Python Reticulum node on 127.0.0.1:47712.

    git clone https://github.com/markqvist/Reticulum ref     # any version
    mkdir -p cfg && cp tool/interop_python/config cfg/config
    python3 -I tool/interop_python/node.py ref cfg           # prints DEST <hash>
    dart run tool/interop_python/path_request.dart <hash> stamped|unstamped
    dart run tool/interop_python/link_request.dart <hash> stamped|unstamped

Reticulum 1.6.2 (2026-12-08): the unstamped path request is not answered and
the unstamped link request is refused; both stamped forms work (path request
stamp ~50 ms, link key ~70 ms).

Keepalives, Python initiator to a Dart responder (a second Python instance,
config_client, connects to the node):

    dart run tool/interop_python/link_responder.dart answer|silent  # DEST <hash>
    python3 -I tool/interop_python/keepalive_initiator.py ref cfg2 <hash>

Answering, the link stays ACTIVE; silent (before 2026-12-08), Python marks it
STALE at 15 s and closes it at 20 s (5 s keepalives on localhost). Python 1.6.2
also drops an unstamped announce: the responder stamps its own (cost 23.5,
about a second).
