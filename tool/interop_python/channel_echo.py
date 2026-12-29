# A channel (RNS Buffer over a link) with the Dart library, stream 0 both ways.
#   python3 -I channel_echo.py ref cfg server          DEST <hash>; echoes
#   python3 -I channel_echo.py ref cfg client <hash>   sends 40 kB to
#       channel_echo.dart server and checks what comes back
import sys, time, threading
sys.path.insert(0, sys.argv[1])
import RNS
r = RNS.Reticulum(sys.argv[2])
if sys.argv[3] == "server":
    d = RNS.Destination(RNS.Identity(), RNS.Destination.IN, RNS.Destination.SINGLE, "interop", "req")
    d.register_request_handler("/talk", lambda p, data, rid, lid, ri, at: True, RNS.Destination.ALLOW_ALL)
    def up(link):
        # Reticulum calls this on a thread of its own for each packet.
        one = threading.Lock()
        def ready(n):
            with one:
                b = buf.read(n)
                if b:
                    buf.write(b)
                    buf.flush()
        buf = RNS.Buffer.create_bidirectional_buffer(0, 0, link.get_channel(), ready)
    d.set_link_established_callback(up)
    d.announce()
    print("DEST", d.hash.hex(), flush=True)
    while True:
        time.sleep(5)
        d.announce()
h = bytes.fromhex(sys.argv[4])
RNS.Transport.request_path(h)
t = time.time()
while not RNS.Transport.has_path(h) and time.time() - t < 20: time.sleep(0.2)
link = RNS.Link(RNS.Destination(RNS.Identity.recall(h), RNS.Destination.OUT, RNS.Destination.SINGLE, "interop", "dreq"))
while link.status != RNS.Link.ACTIVE and time.time() - t < 35: time.sleep(0.1)
got = bytearray()
lock = threading.Lock()
def ready(n):
    with lock:
        b = buf.read(n)
        if b: got.extend(b)
buf = RNS.Buffer.create_bidirectional_buffer(0, 0, link.get_channel(), ready)
rr = link.request("/talk", None, timeout=15)
while rr.status in (RNS.RequestReceipt.SENT, RNS.RequestReceipt.DELIVERED): time.sleep(0.1)
want = (b"the quick brown fox " * 1000) + bytes((i * 7 + (i >> 8)) & 255 for i in range(20000))
s = time.time()
at = 0
while at < len(want):
    n = buf.write(want[at:at + 400]) or 0
    buf.flush()
    at += n
while len(got) < len(want) and time.time() - s < 60: time.sleep(0.05)
print("python client:", len(got), "bytes back,", "the same" if bytes(got) == want else "DIFFERENT", f"in {time.time() - s:.1f}s", flush=True)
