# The node on 47712 (instead of node.py): waits for own_path.dart to connect,
# asks for the path to the hash typed on its input and says how long it took.
import sys, time
sys.path.insert(0, sys.argv[1])
import RNS
r = RNS.Reticulum(sys.argv[2])
print("READY", flush=True)
dest_hash = bytes.fromhex(sys.stdin.readline().strip())
print("known before:", RNS.Transport.has_path(dest_hash), flush=True)
RNS.Transport.request_path(dest_hash)
t = time.time()
while not RNS.Transport.has_path(dest_hash) and time.time() - t < 15: time.sleep(0.05)
print("path:", RNS.Transport.has_path(dest_hash), "after %.2f s" % (time.time() - t),
      "identity:", RNS.Identity.recall(dest_hash) is not None, flush=True)
