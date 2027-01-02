#!/usr/bin/env bash
# Copyright 2027 Zyvor AI Labs · https://zyvor.dev
# SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
# ============================================================================
# selftest-udpcheck.sh — health checks of UDP VIPs, end to end.
#
#   1. default      a UDP VIP whose backend has no TCP listener stays healthy
#                   and answers (a TCP connect would mark it down).
#   2. dead server  the server stops: ICMP port unreachable marks it down.
#   3. send/expect  a server that answers wrongly is down although it is
#                   listening; it recovers when it answers right.
#   4. shared       a backend address:port behind a TCP and a UDP VIP keeps the
#                   TCP connect.
#
# Must run as root (netns + BPF attach). Usage: sudo ./scripts/selftest-udpcheck.sh
# ============================================================================
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PASS=0; FAIL=0
pass() { PASS=$((PASS + 1)); echo "  [pass] $1"; }
fail() { FAIL=$((FAIL + 1)); echo "  [FAIL] $1"; }
section() { echo ""; echo "=== $1 ==="; }
check_eq() { [ "$2" = "$3" ] && pass "$1 ($3)" || fail "$1: got '$2', want '$3'"; }

[ "$(id -u)" -eq 0 ] || { echo "selftest-udpcheck.sh must run as root (netns + BPF attach)." >&2; exit 1; }

RIVORAD="${RIVORAD:-${ROOT}/bin/rivorad}"
[ -x "$RIVORAD" ] || RIVORAD="$(command -v rivorad || echo "$RIVORAD")"
BPF_DIR="${BPF_DIR:-${ROOT}/bpf}"
[ -f "${BPF_DIR}/xdp_ingress.o" ] || BPF_DIR="/usr/local/share/rivora/bpf"
for f in "$RIVORAD" "${BPF_DIR}/xdp_ingress.o" "${BPF_DIR}/tc_nat.o"; do
    [ -e "$f" ] || { echo "missing: $f" >&2; exit 1; }
done

SUFFIX="$$"
BR="brud${SUFFIX}"
NS_LB="ud-lb-${SUFFIX}"; NS_CL="ud-cl-${SUFFIX}"; NS_BE="ud-be-${SUFFIX}"
VIP=10.85.0.100; BE=10.85.0.11
WORK="$(mktemp -d /tmp/rivora-udpcheck.XXXXXX)"
CONFIG="${WORK}/config.yaml"; LOG="${WORK}/rivorad.log"
RIVORAD_PID=""; HOLDER=""

cleanup() {
    [ -n "$RIVORAD_PID" ] && kill "$RIVORAD_PID" 2>/dev/null && wait "$RIVORAD_PID" 2>/dev/null
    [ -n "$HOLDER" ] && kill "$HOLDER" 2>/dev/null
    for ns in "$NS_LB" "$NS_CL" "$NS_BE"; do
        ip netns pids "$ns" 2>/dev/null | xargs -r kill 2>/dev/null
        ip netns del "$ns" 2>/dev/null
    done
    ip link del "$BR" 2>/dev/null
    rm -rf "$WORK"
}
trap cleanup EXIT

for role in lb cl be; do ip link del "ud-${role}" 2>/dev/null; ip link del "ud-${role}-br" 2>/dev/null; done
sleep 0.3
ip link add "$BR" type bridge; ip link set "$BR" up
for spec in "lb $NS_LB 10.85.0.1" "cl $NS_CL 10.85.0.2" "be $NS_BE $BE"; do
    read -r role ns addr <<<"$spec"
    ip netns add "$ns"
    ip link add "ud-${role}" type veth peer name "ud-${role}-br"
    ip link set "ud-${role}" netns "$ns"
    ip link set "ud-${role}-br" master "$BR" up
    ethtool -K "ud-${role}-br" tx off rx off gso off gro off tso off >/dev/null 2>&1
    ip netns exec "$ns" ip link set lo up
    ip netns exec "$ns" ip link set "ud-${role}" up
    ip netns exec "$ns" ethtool -K "ud-${role}" tx off rx off gso off gro off tso off >/dev/null 2>&1
    ip netns exec "$ns" ip addr add "${addr}/24" dev "ud-${role}"
done
ip netns exec "$NS_LB" sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.ud-lb.send_redirects=0
ip netns exec "$NS_LB" ip addr add "${VIP}/32" dev ud-lb
ip netns exec "$NS_BE" ip route add 10.85.0.2/32 via 10.85.0.1 dev ud-be
# One mount namespace holding a private bpffs for rivorad.
ip netns exec "$NS_LB" sh -c 'mount -t bpf bpf /sys/fs/bpf && exec sleep 3600' &
HOLDER=$!
for _ in $(seq 1 50); do [ "$(cat "/proc/$HOLDER/comm" 2>/dev/null)" = sleep ] && break; sleep 0.1; done

# A UDP server: answers "pong" to every datagram, or "busy" while the flag file exists.
# It answers nothing to an empty datagram (the default probe's), like many protocols.
cat >"${WORK}/server.py" <<'PY'
import os, socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.85.0.11", int(sys.argv[1])))
while True:
    d, peer = s.recvfrom(2048)
    if d:
        s.sendto(b"busy" if os.path.exists(sys.argv[2]) else b"pong", peer)
PY
udp_server() { ip netns exec "$NS_BE" python3 "${WORK}/server.py" "$1" "${WORK}/busy" >/dev/null 2>&1 & echo $!; }
A_PID=$(udp_server 9001)   # default probe
udp_server 9002 >/dev/null # send/expect
udp_server 9003 >/dev/null # shared with a TCP VIP, which has no listener

cat >"$CONFIG" <<EOF
interface: ud-lb
apiListen: 127.0.0.1:9870
healthCheck: {interval: 1s, timeout: 400ms, failThreshold: 2, successThreshold: 1}
vips:
  - {address: ${VIP}, port: 5001, protocol: udp, mode: nat, backends: [{address: ${BE}, port: 9001}]}
  - {address: ${VIP}, port: 5002, protocol: udp, mode: nat, healthCheck: {type: udp, send: ping, expect: pong}, backends: [{address: ${BE}, port: 9002}]}
  - {address: ${VIP}, port: 5003, protocol: udp, mode: nat, backends: [{address: ${BE}, port: 9003}]}
  - {address: ${VIP}, port: 5003, protocol: tcp, mode: nat, backends: [{address: ${BE}, port: 9003}]}
EOF

nsenter -t "$HOLDER" -m -n -- "$RIVORAD" -config "$CONFIG" -bpf-dir "$BPF_DIR" >"$LOG" 2>&1 &
RIVORAD_PID=$!
up=0
for _ in $(seq 1 60); do
    ip netns exec "$NS_LB" curl -sf http://127.0.0.1:9870/api/v1/vips >/dev/null 2>&1 && { up=1; break; }
    sleep 0.25
done
[ "$up" = 1 ] || { fail "rivorad did not start"; tail -20 "$LOG"; exit 1; }

# healthy <port> <proto> -> 1|0 for that VIP's backend, from the API
vips_json() { ip netns exec "$NS_LB" curl -s --max-time 3 http://127.0.0.1:9870/api/v1/vips; }
healthy() {
    vips_json | python3 -c '
import json, sys
for v in json.load(sys.stdin):
    if v["vipPort"] == int(sys.argv[1]) and v["protocol"] == sys.argv[2]:
        print(int(v["backends"][0]["healthy"]))
' "$1" "$2"
}
wait_healthy() {
    for _ in $(seq 1 20); do [ "$(healthy "$1" "$2")" = "$3" ] && return 0; sleep 0.5; done
    return 1
}
ask() {
    ip netns exec "$NS_CL" python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1)
try:
    s.sendto(b"ping", (sys.argv[1], int(sys.argv[2]))); print(s.recv(64).decode())
except OSError:
    print("fail")
' "$VIP" "$1"
}

section "1. a UDP-only backend is probed over UDP"
sleep 4
check_eq "backend with no TCP listener is healthy" "$(healthy 5001 udp)" 1
check_eq "it answers through the VIP" "$(ask 5001)" pong

section "2. nothing listening"
kill "$A_PID"
wait_healthy 5001 udp 0 && pass "marked down on ICMP port unreachable" || fail "dead UDP server stayed healthy"

section "3. send/expect"
check_eq "healthy while it answers pong" "$(healthy 5002 udp)" 1
touch "${WORK}/busy"
wait_healthy 5002 udp 0 && pass "a wrong reply marks it down" || fail "wrong reply left it healthy"
rm -f "${WORK}/busy"
wait_healthy 5002 udp 1 && pass "recovered" || fail "never recovered"

section "4. a backend shared with a TCP VIP keeps the TCP connect"
check_eq "no TCP listener: down for the TCP VIP" "$(healthy 5003 tcp)" 0
check_eq "and for the UDP VIP, which shares the probe" "$(healthy 5003 udp)" 0

[ "$FAIL" -gt 0 ] && { echo "--- rivorad log"; tail -n 30 "$LOG"; vips_json; echo; }
echo ""
echo "summary: pass=${PASS} fail=${FAIL}"
[ "$FAIL" -eq 0 ]
