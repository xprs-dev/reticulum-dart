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
