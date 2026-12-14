"""Two upstream LXMF clients against an XPRS propagation node.

    lxmf-ref tool/lxmf_prop_peer.py <rns config dir> <node propagation dest hex>

Alice sends Bob a message PROPAGATED through the node (Bob is never online
for a direct delivery); then Bob asks the node for his messages. Prints
lines the Dart harness reads:

    PEER_NODE_SEEN <name>         the node's announce passed LXMF's checks
    PEER_UPLOADED <state>         Alice's message reached the node
    PEER_BOB_GOT <content>        Bob fetched it from the node
    PEER_FAIL <why>
"""
import os
import sys
import time

import RNS
import LXMF

cfg, node_hex = sys.argv[1], sys.argv[2]
node_hash = bytes.fromhex(node_hex)
base = os.path.join(cfg, "peer")
os.makedirs(base, exist_ok=True)

RNS.Reticulum(configdir=cfg, loglevel=RNS.LOG_WARNING)


def say(*a):
    print(*a, flush=True)


def wait(cond, secs, step=0.25):
    end = time.time() + secs
    while time.time() < end:
        if cond():
            return True
        time.sleep(step)
    return False


alice_id = RNS.Identity()
bob_id = RNS.Identity()

alice = LXMF.LXMRouter(identity=alice_id, storagepath=os.path.join(base, "alice"))
alice_dest = alice.register_delivery_identity(alice_id, display_name="alice")

# The node must be known with LXMF-valid announce data.
RNS.Transport.request_path(node_hash)
if not wait(lambda: RNS.Transport.has_path(node_hash), 30):
    say("PEER_FAIL no path to the node")
    sys.exit(1)
app_data = RNS.Identity.recall_app_data(node_hash)
if not LXMF.pn_announce_data_is_valid(app_data):
    say("PEER_FAIL node announce data not valid for LXMF")
    sys.exit(1)
meta = RNS.vendor.umsgpack.unpackb(app_data)[6]
say("PEER_NODE_SEEN", (meta.get(1) or b"").decode("utf-8", "replace"))

alice.set_outbound_propagation_node(node_hash)
bob_out = RNS.Destination(bob_id, RNS.Destination.OUT, RNS.Destination.SINGLE, "lxmf", "delivery")
msg = LXMF.LXMessage(bob_out, alice_dest, "hello bob via the xprs node", "test",
                     desired_method=LXMF.LXMessage.PROPAGATED)
alice.handle_outbound(msg)
if not wait(lambda: msg.state in (LXMF.LXMessage.SENT, LXMF.LXMessage.DELIVERED, LXMF.LXMessage.FAILED), 90):
    say("PEER_FAIL upload timed out, state", msg.state)
    sys.exit(1)
if msg.state == LXMF.LXMessage.FAILED:
    say("PEER_FAIL upload failed")
    sys.exit(1)
say("PEER_UPLOADED", msg.state)

# Bob comes online and syncs from the node.
got = []
bob = LXMF.LXMRouter(identity=bob_id, storagepath=os.path.join(base, "bob"))
bob.register_delivery_identity(bob_id, display_name="bob")
bob.register_delivery_callback(lambda m: got.append(m))
bob.set_outbound_propagation_node(node_hash)
bob.request_messages_from_propagation_node(bob_id)
if not wait(lambda: len(got) > 0, 90):
    say("PEER_FAIL bob got nothing, transfer state", bob.propagation_transfer_state)
    sys.exit(1)
say("PEER_BOB_GOT", got[0].content_as_string())
sys.exit(0)
