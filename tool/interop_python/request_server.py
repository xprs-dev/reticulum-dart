# A Python request server: /small answers in one packet, /big (200 kB of
# text) as a bz2-compressed response Resource. Prints DEST <hash>.
import sys, time
sys.path.insert(0, sys.argv[1])
import RNS
r = RNS.Reticulum(sys.argv[2])
idn = RNS.Identity()
d = RNS.Destination(idn, RNS.Destination.IN, RNS.Destination.SINGLE, "interop", "req")
big = (b"the quick brown fox jumps over the lazy dog " * 5000)[:200000]
d.register_request_handler("/small", lambda p, data, rid, lid, ri, at: b"small:" + (data or b""), RNS.Destination.ALLOW_ALL)
d.register_request_handler("/big", lambda p, data, rid, lid, ri, at: big, RNS.Destination.ALLOW_ALL)
d.announce()
print("DEST", d.hash.hex(), flush=True)
while True:
    time.sleep(5)
    d.announce()
