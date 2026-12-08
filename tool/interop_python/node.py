import sys, time
sys.path.insert(0, sys.argv[1])
import RNS
r = RNS.Reticulum(sys.argv[2])
idn = RNS.Identity()
d = RNS.Destination(idn, RNS.Destination.IN, RNS.Destination.SINGLE, "interop", "pr")
d.set_link_established_callback(lambda l: print("LINK ESTABLISHED", l, flush=True))
print("DEST", d.hash.hex(), flush=True)
while True: time.sleep(1)
