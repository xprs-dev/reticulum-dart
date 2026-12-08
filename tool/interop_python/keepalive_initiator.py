# Links to the Dart responder (link_responder.dart) and reports, every 5 s,
# whether Python still holds the link (keepalive answered) or closed it.
import sys, time
sys.path.insert(0, sys.argv[1])
import RNS
r = RNS.Reticulum(sys.argv[2])
dest_hash = bytes.fromhex(sys.argv[3])
RNS.Transport.request_path(dest_hash)
t = time.time()
while not RNS.Transport.has_path(dest_hash) and time.time() - t < 20: time.sleep(0.2)
idn = RNS.Identity.recall(dest_hash)
d = RNS.Destination(idn, RNS.Destination.OUT, RNS.Destination.SINGLE, "interop", "ka")
link = RNS.Link(d)
names = {0: "PENDING", 1: "HANDSHAKE", 2: "ACTIVE", 3: "STALE", 4: "CLOSED"}
for i in range(9):
    time.sleep(5)
    print(f"{(i+1)*5:3d} s: {names.get(link.status, link.status)}", flush=True)
