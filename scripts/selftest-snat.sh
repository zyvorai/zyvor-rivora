#!/usr/bin/env bash
# Copyright 2027 Zyvor AI Labs · https://zyvor.dev
# SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
# ============================================================================
# selftest-snat.sh — full-NAT sourceNAT, with backends that do NOT route back
# through the load balancer.
#
# The client is behind a router, and the backends' default route is that router,
# so a plain full-NAT reply goes backend -> router -> client and never passes the
# balancer's reverse NAT. This is the shape of a Kubernetes endpoint on a node
# other than the one announcing the VIP. The test asserts it fails without
# sourceNAT and works with it, over IPv4 and IPv6, TCP and UDP, and also covers
# port collisions, fragments, path-MTU errors, a persisted restart, a flushed
# netfilter ruleset and -detach.
#
# Isolated netns/veth/bridge topology. Must run as root; needs ethtool and nft.
# Usage: sudo ./scripts/selftest-snat.sh
# ============================================================================
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

PASS=0
FAIL=0
pass() { PASS=$((PASS + 1)); echo "  [pass] $1"; }
fail() { FAIL=$((FAIL + 1)); echo "  [FAIL] $1"; }
section() { echo ""; echo "=== $1 ==="; }
summary() { echo ""; echo "summary: pass=${PASS} fail=${FAIL}"; }

if [ "$(id -u)" -ne 0 ]; then
    echo "selftest-snat.sh must run as root (netns + BPF attach)." >&2
    exit 1
fi
for tool in ethtool nft nsenter python3 curl; do
    command -v "$tool" >/dev/null 2>&1 || { echo "selftest-snat.sh needs $tool." >&2; exit 1; }
done

RIVORAD="${ROOT}/bin/rivorad"
[ -x "$RIVORAD" ] || RIVORAD="$(command -v rivorad || echo "$RIVORAD")"
BPF_DIR="${ROOT}/bpf"
[ -f "${BPF_DIR}/xdp_ingress.o" ] || BPF_DIR="/usr/local/share/rivora/bpf"
[ -x "$RIVORAD" ] && [ -f "${BPF_DIR}/xdp_ingress.o" ] && [ -f "${BPF_DIR}/tc_nat.o" ] || {
    echo "selftest-snat.sh: build first (make bpf build)" >&2; exit 1; }

# client(10.89.1.2) -- router(.1.1 | .0.254) -- bridge -- lb(10.89.0.1), backend(10.89.0.11)
# and fd00:89:1::/64, fd00:89::/64 likewise.
SUFFIX="$$"
BR="rbrsn${SUFFIX}"
NS_LB="riv-slb-${SUFFIX}"
NS_RT="riv-srt-${SUFFIX}"
NS_CL="riv-scl-${SUFFIX}"
NS_BE="riv-sbe-${SUFFIX}"
NAT4=10.89.0.100  NAT6=fd00:89::100     # sourceNAT added by a reload
PLAIN4=10.89.0.101                      # never source-NATed: the control
VIP_PORT=8080
BE_PORT=9090
WORK="$(mktemp -d /tmp/rivora-selftest-snat.XXXXXX)"
CONFIG="${WORK}/config.yaml"
LOG="${WORK}/rivorad.log"
API="127.0.0.1:9877"
RIVORAD_PID=""
HOLDER=""

cleanup() {
    [ -n "$RIVORAD_PID" ] && kill "$RIVORAD_PID" 2>/dev/null && wait "$RIVORAD_PID" 2>/dev/null
    [ -n "$HOLDER" ] && lb_bpf "$RIVORAD" -detach >/dev/null 2>&1
    for ns in "$NS_LB" "$NS_RT" "$NS_CL" "$NS_BE"; do
        ip netns pids "$ns" 2>/dev/null | xargs -r kill 2>/dev/null
        ip netns del "$ns" 2>/dev/null
    done
    ip link del "$BR" 2>/dev/null
    rm -rf "$WORK"
}
trap cleanup EXIT
in_ns() { local ns="$1"; shift; ip netns exec "$ns" "$@"; }

# lb_bpf <cmd...>: run in the balancer's netns AND the one mount namespace that holds its bpffs.
# Every `ip netns exec` makes a new mount namespace, where pinned links and maps would not be seen.
lb_bpf() { nsenter -t "$HOLDER" -m -n -- "$@"; }

for role in lb rt cl be rc; do
    ip link del "sn-${role}" 2>/dev/null
    ip link del "sn-${role}-br" 2>/dev/null
done
sleep 0.3

ip link add "$BR" type bridge; ip link set "$BR" up
for ns in "$NS_LB" "$NS_RT" "$NS_CL" "$NS_BE"; do ip netns add "$ns"; in_ns "$ns" ip link set lo up; done

# veth <netns> <name>: a leg of the LAN bridge.
lan_port() {
    ip link add "sn-$2" type veth peer name "sn-$2-br"
    ip link set "sn-$2" netns "$1"
    ip link set "sn-$2-br" master "$BR" up
    ethtool -K "sn-$2-br" tx off rx off gso off gro off tso off >/dev/null 2>&1
}
lan_port "$NS_LB" lb
lan_port "$NS_RT" rt
lan_port "$NS_BE" be
ip link add sn-rc netns "$NS_RT" type veth peer name sn-cl netns "$NS_CL"

# setup <netns> <dev> <v4> <v6>: no offloads (every checksum is real and every size honest).
setup() {
    in_ns "$1" sysctl -qw "net.ipv6.conf.$2.accept_dad=0"
    in_ns "$1" ethtool -K "$2" tx off rx off gso off gro off tso off >/dev/null 2>&1
    in_ns "$1" ip link set "$2" up
    in_ns "$1" ip addr add "$3" dev "$2"
    in_ns "$1" ip -6 addr add "$4" dev "$2" nodad
}
setup "$NS_LB" sn-lb 10.89.0.1/24 fd00:89::1/64
setup "$NS_BE" sn-be 10.89.0.11/24 fd00:89::11/64
setup "$NS_RT" sn-rt 10.89.0.254/24 fd00:89::254/64
setup "$NS_RT" sn-rc 10.89.1.1/24 fd00:89:1::1/64
setup "$NS_CL" sn-cl 10.89.1.2/24 fd00:89:1::2/64
in_ns "$NS_CL" ip addr add 10.89.1.3/24 dev sn-cl
in_ns "$NS_CL" ip route add default via 10.89.1.1
in_ns "$NS_CL" ip -6 route add default via fd00:89:1::1
# The backend's way to the client is the router, NOT the load balancer.
in_ns "$NS_BE" ip route add default via 10.89.0.254
in_ns "$NS_BE" ip -6 route add default via fd00:89::254
in_ns "$NS_LB" ip route add default via 10.89.0.254
in_ns "$NS_LB" ip -6 route add default via fd00:89::254
in_ns "$NS_RT" sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.sn-rt.send_redirects=0
in_ns "$NS_LB" sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.sn-lb.send_redirects=0
for a in "$NAT4" "$PLAIN4"; do in_ns "$NS_LB" ip addr add "$a/32" dev sn-lb; done
# preferred_lft 0: an IPv6 VIP held on the interface must not be picked as the source address.
in_ns "$NS_LB" ip -6 addr add "$NAT6/128" dev sn-lb nodad preferred_lft 0
ip netns exec "$NS_LB" sh -c 'mount -t bpf bpf /sys/fs/bpf && exec sleep 3600' &
HOLDER=$!
for _ in $(seq 1 50); do [ "$(cat "/proc/$HOLDER/comm" 2>/dev/null)" = sleep ] && break; sleep 0.1; done

# The server answers with "<peer address> <peer port>". A request "big N" also gets N bytes back.
cat >"${WORK}/server.py" <<'PY'
import socket, sys, threading
port = int(sys.argv[1])
def tcp(addr, fam):
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, port)); s.listen(64)
    def handle(c, peer):
        try:
            while True:
                req = c.recv(64).split()
                if not req:
                    break
                c.sendall(("%s %d\n" % (peer[0], peer[1])).encode())
                if req[0] == b"big":
                    c.sendall(b"x" * int(req[1]))
        except OSError:
            pass
        c.close()
    while True:
        c, peer = s.accept()
        threading.Thread(target=handle, args=(c, peer), daemon=True).start()
def udp(addr, fam):
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.bind((addr, port))
    while True:
        d, peer = s.recvfrom(65535)
        head = ("%s %d\n" % (peer[0], peer[1])).encode()
        try:
            s.sendto(head + d, peer)
        except OSError:
            pass
for addr, fam in (("10.89.0.11", socket.AF_INET), ("fd00:89::11", socket.AF_INET6)):
    for fn in (tcp, udp):
        threading.Thread(target=fn, args=(addr, fam), daemon=True).start()
threading.Event().wait()
PY
ip netns exec "$NS_BE" python3 "${WORK}/server.py" "$BE_PORT" >/dev/null 2>&1 &

cat >"${WORK}/client.py" <<'PY'
import os, socket, sys
def fam(a): return socket.AF_INET6 if ":" in a else socket.AF_INET
def line(s):
    b = b""
    while not b.endswith(b"\n"):
        c = s.recv(1)
        if not c: raise OSError("closed")
        b += c
    return b.decode().split()
def tcp(vip, port, src=("", 0), big=0):
    s = socket.socket(fam(vip), socket.SOCK_STREAM); s.settimeout(3 if big else 1.5)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if src[0] or src[1]: s.bind(src)
    s.connect((vip, port))
    s.sendall(b"big %d" % big if big else b"hi")
    seen = line(s)
    got = 0
    while got < big:
        d = s.recv(65535)
        if not d: raise OSError("short")
        got += len(d)
    return s, seen
def udp(vip, port, size):
    s = socket.socket(fam(vip), socket.SOCK_DGRAM); s.settimeout(1.5)
    data = os.urandom(size)
    s.sendto(data, (vip, port))
    got, peer = s.recvfrom(65535)
    head, body = got.split(b"\n", 1)
    if body != data or (peer[0], peer[1]) != (vip, port): raise OSError("corrupt, or not from the VIP")
    return head.decode().split()
mode, vip, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
if mode in ("tcp", "udp"):
    n, size = int(sys.argv[4]), int(sys.argv[5])
    ok, seen = 0, set()
    for _ in range(n):
        try:
            if mode == "tcp":
                s, who = tcp(vip, port, big=size); s.close()
            else:
                who = udp(vip, port, size or 100)
            ok += 1; seen.add(who[0])
        except OSError:
            pass
    print(ok, ",".join(sorted(seen)) or "-")
elif mode == "collide":
    # Two clients, the same source port, the same VIP, at the same time.
    try:
        a, wa = tcp(vip, port, ("10.89.1.2", 45123))
        b, wb = tcp(vip, port, ("10.89.1.3", 45123))
        for s in (a, b):
            s.sendall(b"hi"); line(s)
        print("ok" if wa[1] != wb[1] and wa[0] == wb[0] else "same", wa, wb)
    except OSError as e:
        print("error", e)
elif mode == "twovips":
    # One client address and source port, two VIP ports sharing a backend, at the same time.
    try:
        src = ("::" if ":" in vip else "10.89.1.2", 45124)
        if ":" in vip: src = ("fd00:89:1::2", 45124)
        a, wa = tcp(vip, port, src)
        b, wb = tcp(vip, int(sys.argv[4]), src)
        for s in (a, b, a, b):
            s.sendall(b"hi"); line(s)
        print("ok" if wa[1] != wb[1] else "same", wa, wb)
    except OSError as e:
        print("error", e)
elif mode == "hold":
    # Keep one connection open; on each line read from the trigger file, use it again.
    import time
    s, _ = tcp(vip, port)
    open(sys.argv[4] + ".up", "w").close()
    while not os.path.exists(sys.argv[4]):
        time.sleep(0.1)
    try:
        s.settimeout(5); s.sendall(b"hi"); line(s); print("ok")
    except OSError as e:
        print("error", e)
PY
client() { in_ns "$NS_CL" timeout 120 python3 "${WORK}/client.py" "$@"; }

write_config() { # write_config <sourceNAT: true|false>
    {
        echo "interface: sn-lb"
        echo "apiListen: ${API}"
        echo "healthCheck: {interval: 1s, timeout: 500ms, failThreshold: 2, successThreshold: 1}"
        echo "vips:"
        for proto in tcp udp; do
            for vip in "$NAT4" "$NAT6"; do
                be=10.89.0.11; [[ "$vip" == *:* ]] && be=fd00:89::11
                echo "  - {address: '$vip', port: ${VIP_PORT}, protocol: ${proto}, mode: nat, sourceNAT: $1, backends: [{address: '$be', port: ${BE_PORT}}]}"
            done
            # The same backend as the first VIP, on another port: for source-port clashes.
            echo "  - {address: ${NAT4}, port: 8081, protocol: ${proto}, mode: nat, sourceNAT: $1, backends: [{address: 10.89.0.11, port: ${BE_PORT}}]}"
            echo "  - {address: '${NAT6}', port: 8081, protocol: ${proto}, mode: nat, sourceNAT: $1, backends: [{address: 'fd00:89::11', port: ${BE_PORT}}]}"
            echo "  - {address: ${PLAIN4}, port: ${VIP_PORT}, protocol: ${proto}, mode: nat, backends: [{address: 10.89.0.11, port: ${BE_PORT}}]}"
        done
    } >"$CONFIG"
}

start_rivorad() {
    nsenter -t "$HOLDER" -m -n -- "$RIVORAD" -config "$CONFIG" -bpf-dir "$BPF_DIR" "$@" >>"$LOG" 2>&1 &
    RIVORAD_PID=$!
    for _ in $(seq 1 60); do
        in_ns "$NS_LB" curl -sf "http://${API}/api/v1/vips" >/dev/null 2>&1 && return 0
        sleep 0.25
    done
    fail "rivorad did not come up"; tail -n 30 "$LOG"; summary; exit 1
}

# expect <label> <wanted successes> <wanted peer> <client args...>
expect() {
    local label="$1" want="$2" peer="$3" n seen
    shift 3
    read -r n seen <<<"$(client "$@")"
    if [ "$n" = "$want" ] && [ "$seen" = "$peer" ]; then
        pass "$label (${n} ok, backend saw ${seen})"
    else
        fail "$label: ${n} ok, backend saw ${seen}; wanted ${want} and ${peer}"
    fi
}

section "Without sourceNAT (the default), a backend that does not route via the balancer is unreachable"
write_config false
start_rivorad -persist-datapath
sleep 2
for vip in "$NAT4" "$NAT6"; do
    expect "TCP to $vip fails" 0 - tcp "$vip" "$VIP_PORT" 3 0
    expect "UDP to $vip fails" 0 - udp "$vip" "$VIP_PORT" 3 0
done
if in_ns "$NS_LB" nft list table inet rivora_snat >/dev/null 2>&1; then
    fail "no VIP asks for sourceNAT, yet the nftables table exists"
else
    pass "no VIP asks for sourceNAT: no nftables table, and"
fi
grep -q "sourceNAT enabled" "$LOG" && fail "the marking program was attached unasked" || pass "no marking program attached"

section "Reload with sourceNAT: true"
write_config true
kill -HUP "$RIVORAD_PID"
sleep 2
in_ns "$NS_LB" nft list table inet rivora_snat >/dev/null 2>&1 && pass "nftables table installed" || fail "nftables table missing"
expect "IPv4 TCP works and the backend sees the balancer" 10 10.89.0.1 tcp "$NAT4" "$VIP_PORT" 10 0
expect "IPv4 UDP" 10 10.89.0.1 udp "$NAT4" "$VIP_PORT" 10 0
expect "IPv6 TCP" 10 fd00:89::1 tcp "$NAT6" "$VIP_PORT" 10 0
expect "IPv6 UDP" 10 fd00:89::1 udp "$NAT6" "$VIP_PORT" 10 0
expect "IPv4 fragmented UDP, both directions" 5 10.89.0.1 udp "$NAT4" "$VIP_PORT" 5 4000
expect "IPv6 fragmented UDP, both directions" 5 fd00:89::1 udp "$NAT6" "$VIP_PORT" 5 4000
expect "the VIP without sourceNAT is unchanged (still unreachable from here)" 0 - tcp "$PLAIN4" "$VIP_PORT" 3 0
out="$(client collide "$NAT4" "$VIP_PORT")"
[[ "$out" == ok* ]] && pass "two clients using the same source port get distinct ports at the backend" || fail "source port collision: $out"

for vip in "$NAT4" "$NAT6"; do
    out="$(client twovips "$vip" "$VIP_PORT" 8081)"
    [[ "$out" == ok* ]] && pass "one source port to two VIPs sharing a backend: both connections work ($vip)" || fail "shared backend, $vip: $out"
done

section "Path-MTU errors reach the backend through the translation"
in_ns "$NS_RT" ip link set sn-rc mtu 1400
for vip in "$NAT4" "$NAT6"; do
    src=10.89.0.1; [[ "$vip" == *:* ]] && src=fd00:89::1
    in_ns "$NS_BE" ip route flush cache 2>/dev/null; in_ns "$NS_BE" ip -6 route flush cache 2>/dev/null
    expect "300 kB reply over a 1400-byte client path ($vip)" 1 "$src" tcp "$vip" "$VIP_PORT" 1 300000
done
in_ns "$NS_RT" ip link set sn-rc mtu 1500

section "Established connections survive a persisted restart"
client hold "$NAT4" "$VIP_PORT" "${WORK}/go" >"${WORK}/hold.out" &
HOLD=$!
for _ in $(seq 1 30); do [ -e "${WORK}/go.up" ] && break; sleep 0.1; done
kill "$RIVORAD_PID"; wait "$RIVORAD_PID" 2>/dev/null
start_rivorad -persist-datapath
grep -q "hot_swapped=.*tcx-ingress-sn-lb" "$LOG" && pass "the marking program was replaced in place" || fail "the marking program's pinned link was not adopted"
touch "${WORK}/go"; wait "$HOLD"
[ "$(cat "${WORK}/hold.out")" = ok ] && pass "the open connection still works" || fail "open connection: $(cat "${WORK}/hold.out")"
expect "new connections work" 5 10.89.0.1 tcp "$NAT4" "$VIP_PORT" 5 0
grep -q "persisted links from an earlier run" "$LOG" && fail "a link was reported as orphaned" || pass "no link reported as orphaned"

section "A flushed ruleset is restored"
in_ns "$NS_LB" nft flush ruleset
restored=0
for _ in $(seq 1 45); do
    in_ns "$NS_LB" nft list table inet rivora_snat >/dev/null 2>&1 && { restored=1; break; }
    sleep 1
done
[ "$restored" = 1 ] && pass "nftables table restored" || fail "nftables table not restored within 45s"
expect "traffic works again" 5 10.89.0.1 tcp "$NAT4" "$VIP_PORT" 5 0

section "-detach removes the nftables table; sourceNAT needs mode nat"
kill "$RIVORAD_PID"; wait "$RIVORAD_PID" 2>/dev/null; RIVORAD_PID=""
lb_bpf "$RIVORAD" -detach >"${WORK}/detach.log" 2>&1
cat "${WORK}/detach.log" >>"$LOG"
grep -q "tcx-ingress-sn-lb" "${WORK}/detach.log" && pass "-detach removed the marking program's link" || fail "-detach did not list the ingress link"
in_ns "$NS_LB" nft list table inet rivora_snat >/dev/null 2>&1 && fail "table still there after -detach" || pass "table removed"
sed 's/mode: nat, sourceNAT: true/mode: dsr, sourceNAT: true/' "$CONFIG" >"${WORK}/bad.yaml"
if in_ns "$NS_LB" timeout 10 "$RIVORAD" -config "${WORK}/bad.yaml" -bpf-dir "$BPF_DIR" >"${WORK}/bad.log" 2>&1; then
    fail "a dsr VIP with sourceNAT was accepted"
elif grep -q "sourceNAT needs mode nat" "${WORK}/bad.log"; then
    pass "a dsr VIP with sourceNAT is rejected at load"
else
    fail "rejected for another reason: $(tail -n 3 "${WORK}/bad.log")"
fi

[ "$FAIL" -gt 0 ] && { echo "--- rivorad log"; tail -n 40 "$LOG"; }
summary
[ "$FAIL" -eq 0 ]
