# Asks the Dart request server (request_server.dart) for /small and /big.
import sys, time
sys.path.insert(0, sys.argv[1])
import RNS
r = RNS.Reticulum(sys.argv[2])
dest_hash = bytes.fromhex(sys.argv[3])
RNS.Transport.request_path(dest_hash)
t = time.time()
while not RNS.Transport.has_path(dest_hash) and time.time() - t < 20: time.sleep(0.2)
d = RNS.Destination(RNS.Identity.recall(dest_hash), RNS.Destination.OUT, RNS.Destination.SINGLE, "interop", "dreq")
link = RNS.Link(d)
t = time.time()
while link.status != RNS.Link.ACTIVE and time.time() - t < 15: time.sleep(0.1)
for path, data in (("/small", b"\x01\x02\x03"), ("/big", None)):
    rr = link.request(path, data, timeout=30)
    while rr.status in (RNS.RequestReceipt.SENT, RNS.RequestReceipt.DELIVERED, RNS.RequestReceipt.RECEIVING): time.sleep(0.1)
    resp = rr.response
    print(f"{path}: " + (f"{len(resp)} bytes, starts {bytes(resp[:19])!r}" if isinstance(resp, (bytes, bytearray)) else f"no answer (status {rr.status})"), flush=True)
