#!/usr/bin/env bash
# Copyright 2027 Zyvor AI Labs · https://zyvor.dev
# SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
# ============================================================================
# selftest-outlier.sh — passive outlier detection, end to end.
#
# Both backends pass their active probe (a separate health port), so only real
# connections can tell that one is broken.
#
#   1. off          the default: the broken backend keeps getting connections.
#   2. refused      its service port is closed (reset): ejected, then all
#                   connections succeed; restored after the ejection time.
#   3. unanswered   its SYNs are dropped: ejected the same way.
#
# IPv4 and IPv6, full-NAT. Must run as root; needs nft.
# Usage: sudo ./scripts/selftest-outlier.sh
# ============================================================================
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PASS=0; FAIL=0
pass() { PASS=$((PASS + 1)); echo "  [pass] $1"; }
fail() { FAIL=$((FAIL + 1)); echo "  [FAIL] $1"; }
section() { echo ""; echo "=== $1 ==="; }

[ "$(id -u)" -eq 0 ] || { echo "selftest-outlier.sh must run as root (netns + BPF attach)." >&2; exit 1; }
for tool in ethtool nft nsenter python3 curl; do
    command -v "$tool" >/dev/null 2>&1 || { echo "selftest-outlier.sh needs $tool." >&2; exit 1; }
done

RIVORAD="${RIVORAD:-${ROOT}/bin/rivorad}"
[ -x "$RIVORAD" ] || RIVORAD="$(command -v rivorad || echo "$RIVORAD")"
BPF_DIR="${BPF_DIR:-${ROOT}/bpf}"
[ -f "${BPF_DIR}/xdp_ingress.o" ] || BPF_DIR="/usr/local/share/rivora/bpf"
for f in "$RIVORAD" "${BPF_DIR}/xdp_ingress.o" "${BPF_DIR}/tc_nat.o"; do
    [ -e "$f" ] || { echo "missing: $f" >&2; exit 1; }
done

SUFFIX="$$"
BR="brol${SUFFIX}"
NS_LB="ol-lb-${SUFFIX}"; NS_CL="ol-cl-${SUFFIX}"; NS_BE="ol-be-${SUFFIX}"
VIP4=10.86.0.100; VIP6=fd00:86::100
WORK="$(mktemp -d /tmp/rivora-outlier.XXXXXX)"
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

for role in lb cl be; do ip link del "ol-${role}" 2>/dev/null; ip link del "ol-${role}-br" 2>/dev/null; done
sleep 0.3
ip link add "$BR" type bridge; ip link set "$BR" up
for spec in "lb $NS_LB 1" "cl $NS_CL 2" "be $NS_BE 11"; do
    read -r role ns host <<<"$spec"
    ip netns add "$ns"
    ip link add "ol-${role}" type veth peer name "ol-${role}-br"
    ip link set "ol-${role}" netns "$ns"
    ip link set "ol-${role}-br" master "$BR" up
    ethtool -K "ol-${role}-br" tx off rx off gso off gro off tso off >/dev/null 2>&1
    ip netns exec "$ns" ip link set lo up
    ip netns exec "$ns" sysctl -qw "net.ipv6.conf.ol-${role}.accept_dad=0"
    ip netns exec "$ns" ethtool -K "ol-${role}" tx off rx off gso off gro off tso off >/dev/null 2>&1
    ip netns exec "$ns" ip link set "ol-${role}" up
    ip netns exec "$ns" ip addr add "10.86.0.${host}/24" dev "ol-${role}"
    ip netns exec "$ns" ip -6 addr add "fd00:86::${host}/64" dev "ol-${role}" nodad
done
ip netns exec "$NS_LB" sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 \
    net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.ol-lb.send_redirects=0
ip netns exec "$NS_LB" ip addr add "${VIP4}/32" dev ol-lb
ip netns exec "$NS_LB" ip -6 addr add "${VIP6}/128" dev ol-lb nodad preferred_lft 0
# Replies go back through the balancer (full-NAT).
ip netns exec "$NS_BE" ip route add 10.86.0.2/32 via 10.86.0.1 dev ol-be
ip netns exec "$NS_BE" ip -6 route add fd00:86::2/128 via fd00:86::1 dev ol-be
ip netns exec "$NS_LB" sh -c 'mount -t bpf bpf /sys/fs/bpf && exec sleep 3600' &
HOLDER=$!
for _ in $(seq 1 50); do [ "$(cat "/proc/$HOLDER/comm" 2>/dev/null)" = sleep ] && break; sleep 0.1; done

cat >"${WORK}/server.py" <<'PY'
import socket, sys, threading
def serve(addr, fam, port):
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, port)); s.listen(128)
    while True:
        c, _ = s.accept(); c.sendall(b"ok\n"); c.close()
for port in map(int, sys.argv[1:]):
    for addr, fam in (("10.86.0.11", socket.AF_INET), ("fd00:86::11", socket.AF_INET6)):
        threading.Thread(target=serve, args=(addr, fam, port), daemon=True).start()
threading.Event().wait()
PY
# 9100 is the health port; 9001 is the good backend, 9002 the one that breaks.
ip netns exec "$NS_BE" python3 "${WORK}/server.py" 9001 9100 >/dev/null 2>&1 &
BAD_PID=""
bad_up() { ip netns exec "$NS_BE" python3 "${WORK}/server.py" 9002 >/dev/null 2>&1 & BAD_PID=$!; sleep 0.5; }
bad_down() { kill "$BAD_PID" 2>/dev/null; wait "$BAD_PID" 2>/dev/null; }

write_config() { # write_config <enabled>
    {
        echo "interface: ol-lb"
        echo "apiListen: 127.0.0.1:9870"
        echo "healthCheck: {interval: 1s, timeout: 500ms}"
        echo "outlierDetection: {enabled: $1, window: 20s, minFailures: 4, failurePercent: 25, ejectionTime: 8s}"
        echo "vips:"
        for pair in "${VIP4} 10.86.0.11" "${VIP6} fd00:86::11"; do
            read -r vip be <<<"$pair"
            echo "  - {address: '$vip', port: 8080, protocol: tcp, mode: nat, healthCheck: {port: 9100}, backends: [{address: '$be', port: 9001}, {address: '$be', port: 9002}]}"
        done
    } >"$CONFIG"
}

start_rivorad() {
    nsenter -t "$HOLDER" -m -n -- "$RIVORAD" -config "$CONFIG" -bpf-dir "$BPF_DIR" >>"$LOG" 2>&1 &
    RIVORAD_PID=$!
    for _ in $(seq 1 60); do
        ip netns exec "$NS_LB" curl -sf http://127.0.0.1:9870/api/v1/vips >/dev/null 2>&1 && return 0
        sleep 0.25
    done
    fail "rivorad did not start"; tail -20 "$LOG"; exit 1
}
stop_rivorad() { kill "$RIVORAD_PID" 2>/dev/null; wait "$RIVORAD_PID" 2>/dev/null; RIVORAD_PID=""; }

# burst <vip> <n> -> how many of n new connections got an answer. The timeout is long
# enough for the client's kernel to retransmit an unanswered SYN (after 1s).
burst() {
    ip netns exec "$NS_CL" python3 -c '
import socket, sys
from concurrent.futures import ThreadPoolExecutor
def one(_):
    try:
        s = socket.create_connection((sys.argv[1], 8080), timeout=1.6); d = s.recv(8); s.close(); return bool(d)
    except OSError:
        return False
with ThreadPoolExecutor(20) as p: print(sum(p.map(one, range(int(sys.argv[2])))))
' "$1" "$2"
}
# ejected <vip> -> the ports of that VIP's ejected backends, e.g. "9002"
ejected() {
    ip netns exec "$NS_LB" curl -s --max-time 3 http://127.0.0.1:9870/api/v1/vips | python3 -c '
import json, sys
print(",".join(str(b["port"]) for v in json.load(sys.stdin) if v["vipAddress"] == sys.argv[1] for b in v["backends"] if b.get("ejected")))
' "$1"
}
wait_ejected() { # wait_ejected <vip> <want> <seconds>
    for _ in $(seq 1 $(($3 * 2))); do [ "$(ejected "$1")" = "$2" ] && return 0; sleep 0.5; done
    return 1
}

section "1. off by default: the broken backend keeps its connections"
write_config false
start_rivorad
n=$(burst "$VIP4" 60)
[ "$n" -lt 55 ] && pass "some connections fail (${n}/60 answered)" || fail "expected failures with 9002 closed: ${n}/60"
sleep 2
[ -z "$(ejected "$VIP4")" ] && pass "nothing is ejected" || fail "ejected while disabled: $(ejected "$VIP4")"
stop_rivorad

check_eject() { # check_eject <vip>
    local vip="$1" n
    burst "$vip" 60 >/dev/null
    wait_ejected "$vip" 9002 6 && pass "$vip: the failing backend is ejected" || fail "$vip: not ejected (ejected: '$(ejected "$vip")')"
    n=$(burst "$vip" 40)
    [ "$n" = 40 ] && pass "$vip: every new connection is answered (40/40)" || fail "$vip: ${n}/40 after ejection"
}

write_config true
start_rivorad
sleep 2

section "2. refused connections"
check_eject "$VIP4"
check_eject "$VIP6"
bad_up
wait_ejected "$VIP4" "" 14 && pass "restored after the ejection time" || fail "never restored"
sleep 1
n=$(burst "$VIP4" 40)
[ "$n" = 40 ] && [ -z "$(ejected "$VIP4")" ] && pass "healthy again and stays in (40/40)" || fail "after recovery: ${n}/40, ejected '$(ejected "$VIP4")'"

section "3. unanswered connections"
stop_rivorad
start_rivorad
sleep 2
ip netns exec "$NS_BE" nft -f - <<'NFT'
table inet drop9002 {
    chain in {
        type filter hook input priority 0;
        tcp dport 9002 drop
    }
}
NFT
check_eject "$VIP4"
check_eject "$VIP6"

[ "$FAIL" -gt 0 ] && { echo "--- rivorad log"; tail -n 30 "$LOG"; }
echo ""
echo "summary: pass=${PASS} fail=${FAIL}"
[ "$FAIL" -eq 0 ]
