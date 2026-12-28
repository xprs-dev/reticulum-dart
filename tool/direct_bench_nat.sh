#!/bin/bash
# Two homes behind routers of their own, a hub on the "internet" between
# them: tool/direct_bench.dart in network namespaces (root).
#   sudo tool/direct_bench_nat.sh <bench program> cone|random [MiB] [ms] [loss]
# ms and loss (e.g. 50 0.2%): the way between the homes, each direction.
# cone: as home routers do (one outside port per socket, whoever it talks
# to). random: another outside port per destination, as big networks do; no
# direct lane is possible there, and the hub has to carry it all.
set -e
B=$(readlink -f "$1"); KIND=${2:-cone}; MB=${3:-60}; T=$(mktemp -d)
for n in net ra rb a b; do ip netns add $n; ip -n $n link set lo up; done
trap 'for n in net ra rb a b; do ip netns pids $n | xargs -r kill; ip netns del $n; done' EXIT
ip -n net link add up0 type veth peer name wan netns ra
ip -n net link add up1 type veth peer name wan netns rb
ip -n a link add eth0 type veth peer name lan netns ra
ip -n b link add eth0 type veth peer name lan netns rb
ad() { ip -n $1 addr add $3 dev $2; ip -n $1 link set $2 up; }
ad net up0 203.0.113.1/24; ad ra wan 203.0.113.10/24
ad net up1 198.51.100.1/24; ad rb wan 198.51.100.10/24
ad ra lan 192.168.1.1/24; ad a eth0 192.168.1.20/24
ad rb lan 192.168.2.1/24; ad b eth0 192.168.2.30/24
ip -n ra route add default via 203.0.113.1
ip -n rb route add default via 198.51.100.1
ip -n a route add default via 192.168.1.1
ip -n b route add default via 192.168.2.1
for r in ra rb net; do ip netns exec $r sysctl -qw net.ipv4.ip_forward=1; done
[ $KIND = random ] && F="random,fully-random" || F=""
[ -n "$4" ] && for r in ra rb; do
  ip netns exec $r tc qdisc add dev wan root netem delay $(($4 / 2))ms ${5:+loss $5} rate 50mbit limit 1000
done
for r in ra rb; do ip netns exec $r nft -f - <<N
table ip nat {
  chain post {
    type nat hook postrouting priority 100;
    oifname "wan" masquerade $F
  }
}
table ip fw {
  chain through {
    type filter hook forward priority 0; policy accept;
    iifname "wan" ct state established,related accept
    iifname "wan" drop
  }
  # Silent to strangers, as a home router is. One that answers "port
  # unreachable" has noted the stranger, and gives its own device another
  # port toward it.
  chain self {
    type filter hook input priority 0; policy accept;
    iifname "wan" ct state established,related accept
    iifname "wan" meta l4proto udp drop
  }
}
N
done
ip netns exec a ping -c1 -W2 198.51.100.10 > /dev/null && echo "each home reaches the other router"
ip netns exec a ping -c1 -W1 192.168.2.30 > /dev/null 2>&1 && { echo "THE HOMES ARE NOT APART"; exit 1; }
cat > $T/stun.py <<'P'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('0.0.0.0', 3478))
while True:
    q, (ip, port) = s.recvfrom(500)
    a = bytes(x ^ y for x, y in zip(socket.inet_aton(ip), q[4:8]))
    s.sendto(b'\1\1\0\x0c' + q[4:20] + b'\0\x20\0\x08\0\1' + (port ^ 0x2112).to_bytes(2, 'big') + a, (ip, port))
P
ip netns exec net python3 $T/stun.py &
ip netns exec net $B hub > $T/hub.log 2>&1 &
sleep 2
ip netns exec a $B share nat-$KIND $MB 203.0.113.1:4242 300 > $T/share.log 2>&1 &
sleep 3
R=0; ip netns exec b $B fetch nat-$KIND $MB 198.51.100.1:4242 | tail -12 || R=1
echo "-- the sharer"; cat $T/share.log
