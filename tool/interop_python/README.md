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

Requests, both ways (a second Python instance for the Python end):

    python3 -I tool/interop_python/request_server.py ref cfg2   # DEST <hash>
    dart run tool/interop_python/request_client.dart <hash>
    dart run tool/interop_python/request_server.dart packed-ids|python-ids
    python3 -I tool/interop_python/request_client.py ref cfg2 <hash>

2026-12-08: a Dart client gets /small (one packet, Reticulum's packet-hash
id) and /big (200 kB, a bz2 response Resource). A Python client gets /small
from a Dart server, and /big only with python-ids
(RnsRequestServer.pythonRequestIds, off until the fleet takes both ids).

Answering for our own destination (2026-12-23). The Dart node announces
nothing on the connection; Python asks and has to get the path:

    python3 -I tool/interop_python/own_path.py ref cfg           # instead of node.py
    dart run tool/interop_python/own_path.dart                   # DEST <hash>

and type that hash into the first one.

A channel (Buffer) both ways, 40 kB echoed and compared:

    python3 -I tool/interop_python/channel_echo.py ref cfg2 server   # DEST <hash>
    dart run tool/interop_python/channel_echo.dart client <hash>
    dart run tool/interop_python/channel_echo.dart server            # DEST <hash>
    python3 -I tool/interop_python/channel_echo.py ref cfg2 client <hash>

2026-12-27: the same bytes back in both directions, nothing sent twice.
