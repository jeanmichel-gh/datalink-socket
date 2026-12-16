#!/usr/bin/env bash
# The kernel's own ICMP, recorded as test fixtures (docs/design/icmp.md,
# "The wire gate"). Builds network namespaces, has the kernel send each
# message release 1 reads, and writes one pcap per case to
# test/fixtures/icmp/, with tshark's reading of it beside it.
#
#   sudo script/icmp-fixtures.sh            # needs root, tcpdump and tshark
#   sudo script/icmp-fixtures.sh fragments  # only the cases named
#
#   h1 ---- lan ---- r1 ==== r2      r1-r2: MTU 1400
#            |
#            r3                       10.50.0.1 and fd00:50::1 on r3's lo
#
# h1's default is r1; r1 reaches 10.50.0.0/24 through r3, on h1's own
# LAN, so it sends h1 a redirect. Every namespace is removed on exit.
set -euo pipefail

out=${OUT:-$(cd "$(dirname "$0")/.." && pwd)/test/fixtures/icmp}
mkdir -p "$out"
p=icmpfx
nss=(h1 lan r1 r2 r3)

cleanup() { for n in "${nss[@]}"; do ip netns del "$p-$n" 2>/dev/null || true; done; }
trap 'cleanup; chown -R "${SUDO_USER:-root}:" "$out"' EXIT
cleanup

x() { local n=$1; shift; ip netns exec "$p-$n" "$@"; }
for n in "${nss[@]}"; do ip netns add "$p-$n"; x "$n" ip link set lo up; done

x lan ip link add br0 type bridge
x lan ip link set br0 up
for n in h1 r1 r3; do
  ip link add "$p-$n" netns "$p-$n" type veth peer name "to-$n" netns "$p-lan"
  x "$n" ip link set "$p-$n" name e0
  x lan ip link set "to-$n" master br0 up
  x "$n" ip link set e0 up
done
ip link add r1e1 netns "$p-r1" mtu 1400 type veth peer name r2e0 netns "$p-r2" mtu 1400
x r1 ip link set r1e1 name e1 up
x r2 ip link set r2e0 name e0 up

for n in h1 r1 r2 r3; do
  x "$n" sysctl -qw net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0
  for i in $(x "$n" ls /sys/class/net); do x "$n" sysctl -qw "net.ipv6.conf.$i.accept_dad=0"; done
done
for n in r1 r2 r3; do x "$n" sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1; done

x h1 ip addr add 10.0.0.10/24 dev e0
x h1 ip addr add fd00::10/64 dev e0
x h1 ip route add default via 10.0.0.1
x h1 ip -6 route add default via fd00::1
x r1 ip addr add 10.0.0.1/24 dev e0
x r1 ip addr add fd00::1/64 dev e0
x r1 ip addr add 10.0.1.1/30 dev e1
x r1 ip addr add fd00:1::1/64 dev e1
x r1 ip route add 10.0.2.1/32 via 10.0.1.2
x r1 ip -6 route add fd00:2::/64 via fd00:1::2
x r1 ip route add 10.50.0.0/24 via 10.0.0.3
# A redirect's target must be the better router's link-local address
# (RFC 4861 section 8.2), and Linux sends none for a global gateway:
# measured, a route via fd00::3 drew no Redirect.
r3ll=$(x r3 ip -6 -o addr show dev e0 scope link | awk '{print $4}' | cut -d/ -f1)
x r1 ip -6 route add fd00:50::/64 via "$r3ll" dev e0
x r2 ip addr add 10.0.1.2/30 dev e0
x r2 ip addr add fd00:1::2/64 dev e0
x r2 ip addr add 10.0.2.1/32 dev lo
x r2 ip addr add fd00:2::1/128 dev lo
x r2 ip route add default via 10.0.1.1
x r2 ip -6 route add default via fd00:1::1
x r3 ip addr add 10.0.0.3/24 dev e0
x r3 ip addr add fd00::3/64 dev e0
x r3 ip addr add 10.50.0.1/32 dev lo
x r3 ip addr add fd00:50::1/128 dev lo
x r3 ip route add default via 10.0.0.1
x r3 ip -6 route add default via fd00::1
# Neighbour entries first, so each case's capture holds its own ICMP and
# not the resolution before it.
x h1 ping -c1 -W1 10.0.0.1 >/dev/null; x h1 ping -6 -c1 -W1 fd00::1 >/dev/null
x r1 ping -c1 -W1 10.0.1.2 >/dev/null; x r1 ping -6 -c1 -W1 fd00:1::2 >/dev/null
x r1 ping -c1 -W1 10.0.0.3 >/dev/null; x r1 ping -6 -c1 -W1 fd00::3 >/dev/null
sleep 1

udp() { x h1 python3 -c "import socket,sys; s=socket.socket(socket.AF_INET6 if ':' in sys.argv[1] else socket.AF_INET, socket.SOCK_DGRAM); s.sendto(b'routescope icmp fixture', (sys.argv[1], 33434))" "$1"; }

only=("$@")

# One case: a name, the filter, then the command run in h1. Skipped when
# cases are named and it is not one of them.
case_() {
  local name=$1 filter=$2; shift 2
  if ((${#only[@]})) && [[ " ${only[*]} " != *" $name "* ]]; then return; fi
  x h1 tcpdump -Z root -U -n -s 0 -i e0 -w "$out/$name.pcap" "$filter" 2>/dev/null &
  local pid=$!
  sleep 1
  "$@" >/dev/null 2>&1 || true
  sleep 1
  kill "$pid"; wait "$pid" 2>/dev/null || true
  # tshark reads as the user who ran sudo: it warns against root. It
  # reads each fragment alone, as datalink-capture does, not reassembled.
  sudo -u "${SUDO_USER:-root}" tshark -r - -T json --no-duplicate-keys -o ip.check_checksum:TRUE \
    -o ip.defragment:FALSE -o ipv6.defragment:FALSE <"$out/$name.pcap" 2>/dev/null >"$out/$name.tshark.json"
  # tcpdump -n's line for each packet, without its time: the summary's words.
  tcpdump -n -r - <"$out/$name.pcap" 2>/dev/null | cut -d' ' -f2- >"$out/$name.tcpdump.txt"
  echo "$name: $(tcpdump -n -r "$out/$name.pcap" 2>/dev/null | wc -l) packets"
}

v4='icmp'
v6='icmp6 and not ip6[40] >= 133'
case_ echo                "$v4" x h1 ping -c1 -W1 10.0.2.1
case_ time-exceeded       "$v4" x h1 ping -c1 -W1 -t1 10.0.2.1
case_ port-unreachable    "$v4" udp 10.0.2.1
case_ net-unreachable     "$v4" x h1 ping -c1 -W1 10.99.0.1
case_ frag-needed         "$v4" x h1 ping -c1 -W1 -M do -s 1472 10.0.2.1
case_ redirect            "$v4" x h1 ping -c1 -W1 10.50.0.1
# A ping without DF across the MTU-1400 hop: r1 fragments the request
# and r2 its reply, which h1 sees as two fragments, the second at offset
# 1376 with no ICMP header.
case_ fragments           "$v4" x h1 ping -c1 -W1 -M dont -s 1472 10.0.2.1
case_ echo6               "$v6" x h1 ping -6 -c1 -W1 fd00:2::1
case_ time-exceeded6      "$v6" x h1 ping -6 -c1 -W1 -t1 fd00:2::1
case_ port-unreachable6   "$v6" udp fd00:2::1
case_ no-route6           "$v6" x h1 ping -6 -c1 -W1 fd00:99::1
case_ packet-too-big      "$v6" x h1 ping -6 -c1 -W1 -M do -s 1452 fd00:2::1
case_ redirect6           'icmp6' x h1 ping -6 -c1 -W1 fd00:50::1
# IPv6 routers do not fragment: h1 fragments its 1648-octet ping to r1,
# and r1 its reply. libpcap's "icmp6" also matches a Fragment header
# whose next header is 58, so the filter keeps all four.
case_ fragments6          "$v6" x h1 ping -6 -c1 -W1 -s 1600 fd00::1
x h1 ip neigh flush dev e0
case_ neighbor6           'icmp6' x h1 ping -6 -c1 -W1 fd00::1

# RFC 4884 and RFC 5837: the incoming interface appended to the errors
# (the kernel's icmp_errors_extension_mask, 0 by default).
for n in r1 r2; do x "$n" sysctl -qw net.ipv4.icmp_errors_extension_mask=1 net.ipv6.icmp.errors_extension_mask=1; done
case_ time-exceeded-ext   "$v4" x h1 ping -c1 -W1 -t1 10.0.2.1
case_ port-unreachable-ext "$v4" udp 10.0.2.1
case_ time-exceeded6-ext  "$v6" x h1 ping -6 -c1 -W1 -t1 fd00:2::1
case_ port-unreachable6-ext "$v6" udp fd00:2::1
