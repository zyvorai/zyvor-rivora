#!/usr/bin/env bash
# Copyright 2027 Zyvor AI Labs · https://zyvor.dev
# SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
# ============================================================================
# selftest-grpccheck.sh — gRPC health checks and per-VIP probe timing, end to end.
#
# The node-wide healthCheck.interval here is 60s, far longer than the test waits,
# so any transition seen on VIP 2 comes from its own interval. VIP 1 keeps the
# node-wide timing as the control. Checks:
#
#   1. baseline          both VIPs answer and both backends are healthy.
#   2. NOT_SERVING       VIP 2's gRPC health service flips while its service port
#                        stays open: down within seconds. VIP 1's backend is
#                        killed too and stays "healthy" (its 60s interval).
#   3. recovery          SERVING again: the backend comes back.
#   4. reload            a SIGHUP changing only the probed service name reaches
#                        the checker; so does one changing only the interval.
#   5. bad config        a too-short interval, and service on a tcp probe, are
#                        refused at start-up.
#
# Needs Go (or a prebuilt GRPCHEALTHSRV) for the gRPC backend. Must run as root.
# Usage: sudo ./scripts/selftest-grpccheck.sh
# ============================================================================
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PASS=0; FAIL=0
pass() { PASS=$((PASS + 1)); echo "  [pass] $1"; }
fail() { FAIL=$((FAIL + 1)); echo "  [FAIL] $1"; }
section() { echo ""; echo "=== $1 ==="; }

[ "$(id -u)" -eq 0 ] || { echo "selftest-grpccheck.sh must run as root (netns + BPF attach)." >&2; exit 1; }

# Prefer this checkout's build over anything installed system-wide, which may
# predate the feature under test.
RIVORAD="${RIVORAD:-${ROOT}/bin/rivorad}"
[ -x "$RIVORAD" ] || RIVORAD="$(command -v rivorad || echo "$RIVORAD")"
if [ -z "${BPF_DIR:-}" ]; then
    BPF_DIR="${ROOT}/bpf"
    [ -f "${BPF_DIR}/xdp_ingress.o" ] || BPF_DIR="/usr/local/share/rivora/bpf"
fi
for f in "$RIVORAD" "${BPF_DIR}/xdp_ingress.o" "${BPF_DIR}/tc_nat.o"; do
    [ -e "$f" ] || { echo "missing: $f" >&2; exit 1; }
done

GRPCHEALTHSRV="${GRPCHEALTHSRV:-${ROOT}/bin/grpchealthsrv}"
if [ ! -x "$GRPCHEALTHSRV" ]; then
    (cd "$ROOT" && go build -o "$GRPCHEALTHSRV" ./scripts/grpchealthsrv) || { echo "cannot build grpchealthsrv" >&2; exit 1; }
fi

SUFFIX="$$"
BR="brgc${SUFFIX}"
NS_LB="gc-lb-${SUFFIX}"; NS_CLIENT="gc-cl-${SUFFIX}"; NS_BE="gc-be-${SUFFIX}"
PORT="8080"; VIP1="10.84.0.100"; VIP2="10.84.0.101"; BE="10.84.0.11"
WORK="$(mktemp -d /tmp/rivora-grpccheck-${SUFFIX}.XXXX)"
CONFIG="${WORK}/config.yaml"; LOG="${WORK}/rivorad.log"; FAILFLAG="${WORK}/health-fails"
BE_PIDS=(); INNER_PID=""; CMDN=0

cleanup() {
    echo quit > "${WORK}/cmd-$((CMDN + 1))" 2>/dev/null
    [ -n "$INNER_PID" ] && kill "$INNER_PID" 2>/dev/null
    pkill -f "rivorad -config ${CONFIG}" 2>/dev/null
    for p in "${BE_PIDS[@]:-}"; do [ -n "$p" ] && ip netns exec "$NS_BE" kill "$p" 2>/dev/null; done
    for ns in "$NS_LB" "$NS_CLIENT" "$NS_BE"; do ip netns del "$ns" 2>/dev/null; done
    ip link del "$BR" 2>/dev/null
    rm -rf "$WORK"
}
trap cleanup EXIT

# Fixed device names + asynchronous veth teardown after `ip netns del`: clear any
# leftovers from a previous run and wait until they are really gone.
clear_stale_links() {
    local n
    for role in lb cl be; do
        ip link del "gc-${role}-br" 2>/dev/null || true
        ip link del "gc-${role}" 2>/dev/null || true
    done
    for n in $(seq 1 50); do
        ip -o link 2>/dev/null | grep -qE ' gc-(lb|cl|be)(-br)?[:@]' || return 0
        sleep 0.1
    done
    echo "stale gc-* links did not go away" >&2; return 1
}

setup_topology() {
    clear_stale_links || exit 1
    ip link add "$BR" type bridge; ip link set "$BR" up
    for pair in "lb:$NS_LB:10.84.0.1" "cl:$NS_CLIENT:10.84.0.2" "be:$NS_BE:${BE}"; do
        role="${pair%%:*}"; rest="${pair#*:}"; ns="${rest%%:*}"; ip_="${rest#*:}"
        ip netns add "$ns"
        ip link add "gc-${role}" type veth peer name "gc-${role}-br"
        ip link set "gc-${role}" netns "$ns"
        ip link set "gc-${role}-br" master "$BR" up
        ip netns exec "$ns" ip link set lo up
        ip netns exec "$ns" ip link set "gc-${role}" up
        ip netns exec "$ns" ip addr add "${ip_}/24" dev "gc-${role}"
    done
    ip netns exec "$NS_LB" sysctl -qw net.ipv4.ip_forward=1
    for v in "$VIP1" "$VIP2"; do ip netns exec "$NS_LB" ip addr add "${v}/32" dev gc-lb; done
    ip netns exec "$NS_BE" ip route add 10.84.0.2/32 via 10.84.0.1 dev gc-be

    # Two raw-TCP "apps": they answer with their name and never stop accepting.
    for spec in "9001 A" "9002 B"; do
        set -- $spec
        ip netns exec "$NS_BE" python3 -c '
import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("10.84.0.11", int(sys.argv[1]))); s.listen(64)
while True:
    c, _ = s.accept(); c.sendall((sys.argv[2] + "\n").encode()); c.close()
' "$1" "$2" >/dev/null 2>&1 &
        BE_PIDS+=($!)
    done
    # The gRPC health server for VIP 2's backend, on its own port. Service "app"
    # is NOT_SERVING while the flag file exists; "ready" always serves.
    ip netns exec "$NS_BE" "$GRPCHEALTHSRV" -listen "${BE}:9102" -fail-file "$FAILFLAG" >/dev/null 2>&1 &
    BE_PIDS+=($!)
    sleep 0.5
}

# write_config <vip2 service> <vip2 interval>
write_config() {
    {
        echo "interface: gc-lb"
        echo "apiListen: 127.0.0.1:9870"
        echo "healthCheck: {interval: 60s, timeout: 500ms, failThreshold: 2, successThreshold: 1}"
        echo "vips:"
        echo "  - {address: ${VIP1}, port: ${PORT}, protocol: tcp, mode: nat, backends: [{address: ${BE}, port: 9001}]}"
        echo "  - {address: ${VIP2}, port: ${PORT}, protocol: tcp, mode: nat, healthCheck: {type: grpc, port: 9102, service: ${1:-app}, interval: ${2:-500ms}}, backends: [{address: ${BE}, port: 9002}]}"
    } > "$CONFIG"
}

write_inner() {
    cat > "${WORK}/inner.sh" <<'INNER'
#!/usr/bin/env bash
# env: RIVORAD CONFIG BPF_DIR WORK LOG
mount -t bpf bpf /sys/fs/bpf 2>/dev/null
start() { echo "=== start $n" >>"$LOG"; "$RIVORAD" -config "$CONFIG" -bpf-dir "$BPF_DIR" >>"$LOG" 2>&1 & RPID=$!; }
wait_api() { for _ in $(seq 1 80); do curl -sf http://127.0.0.1:9870/api/v1/vips >/dev/null 2>&1 && return 0; sleep 0.1; done; return 1; }
n=1
while :; do
    while [ ! -f "${WORK}/cmd-$n" ]; do sleep 0.02; done
    case "$(cat "${WORK}/cmd-$n")" in
        start) start; wait_api ;;
        hup)   kill -HUP "$RPID"; sleep 1.2 ;;
        stop)  kill -TERM "$RPID"; wait "$RPID" 2>/dev/null ;;
        # Runs rivorad in the foreground and records its exit status, for a start expected to fail.
        try)   echo "=== try $n" >>"$LOG"; timeout 10 "$RIVORAD" -config "$CONFIG" -bpf-dir "$BPF_DIR" >>"$LOG" 2>&1; echo $? > "${WORK}/exit-$n" ;;
        quit)  break ;;
    esac
    touch "${WORK}/ack-$n"; n=$((n + 1))
done
INNER
    chmod +x "${WORK}/inner.sh"
}

lb() {
    CMDN=$((CMDN + 1))
    echo "$1" > "${WORK}/cmd-${CMDN}"
    for _ in $(seq 1 400); do [ -f "${WORK}/ack-${CMDN}" ] && return 0; sleep 0.05; done
    return 1
}

# probe <ip> <port>  -> what the server answers, or "fail"
probe() {
    ip netns exec "$NS_CLIENT" python3 -c '
import socket, sys
try:
    s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=1.0)
    d = s.recv(16).decode().strip(); s.close(); print(d or "fail")
except Exception:
    print("fail")
' "$1" "$2"
}

metrics() { ip netns exec "$NS_LB" curl -s --max-time 3 http://127.0.0.1:9871/metrics; }
# healthy <vip> -> 1|0 for that VIP's backend
healthy() { metrics | grep '^rivora_backend_healthy{' | grep "vip=\"$1:${PORT}\"" | awk '{print $NF}' | head -1; }
wait_healthy() {   # wait_healthy <vip> <want 0|1> [seconds]
    for _ in $(seq 1 $(( ${3:-12} * 2 ))); do [ "$(healthy "$1")" = "$2" ] && return 0; sleep 0.5; done
    return 1
}
check_eq() { [ "$2" = "$3" ] && pass "$1 ($3)" || fail "$1: got '$2', want '$3'"; }

setup_topology
write_config app 500ms
write_inner
export RIVORAD CONFIG BPF_DIR WORK LOG
ip netns exec "$NS_LB" "${WORK}/inner.sh" >/dev/null 2>&1 &
INNER_PID=$!
lb start || { fail "rivorad did not start"; tail -20 "$LOG"; exit 1; }

section "1. baseline"
sleep 2   # several VIP 2 probes
check_eq "VIP 1's backend is healthy (node-wide tcp probe)" "$(healthy $VIP1)" 1
check_eq "VIP 2's backend is healthy (grpc probe)" "$(healthy $VIP2)" 1
check_eq "VIP 1 answers" "$(probe $VIP1 $PORT)" A
check_eq "VIP 2 answers" "$(probe $VIP2 $PORT)" B

section "2. NOT_SERVING while the service port stays open"
ip netns exec "$NS_BE" kill "${BE_PIDS[0]}"   # VIP 1's app dies too
touch "$FAILFLAG"
wait_healthy "$VIP2" 0 8 && pass "VIP 2's backend was marked down on its 500ms interval" || fail "VIP 2's backend stayed healthy"
check_eq "VIP 2 stops answering" "$(probe $VIP2 $PORT)" fail
check_eq "the backend's service port still accepts TCP directly" "$(probe $BE 9002)" B
check_eq "VIP 1's dead backend is still up (node-wide 60s interval)" "$(healthy $VIP1)" 1

section "3. recovery"
rm -f "$FAILFLAG"
wait_healthy "$VIP2" 1 8 && pass "VIP 2's backend came back on SERVING" || fail "VIP 2's backend never recovered"
sleep 1.2
check_eq "VIP 2 answers again" "$(probe $VIP2 $PORT)" B

section "4. reloads that change only the probe"
touch "$FAILFLAG"
wait_healthy "$VIP2" 0 8 && pass "down again while \"app\" is NOT_SERVING" || fail "VIP 2's backend was not marked down"
write_config ready 500ms
lb hup
wait_healthy "$VIP2" 1 8 && pass "SIGHUP moved the probe to service \"ready\" and the backend recovered" || fail "the reload did not reach the checker"
write_config app 60s      # slow it down: the failing service must now go unnoticed
lb hup
sleep 3
check_eq "with a 60s interval from a reload, nothing is noticed yet" "$(healthy $VIP2)" 1
write_config app 500ms    # and speed it up again: applies at once
lb hup
wait_healthy "$VIP2" 0 8 && pass "a shorter interval from a reload applies immediately" || fail "the new interval did not apply"
lb stop

section "5. bad config is refused at start-up"
write_config app 1ms
lb try
X=$(cat "${WORK}/exit-${CMDN}" 2>/dev/null)
[ "$X" = 1 ] && pass "a 1ms interval is refused (exit ${X})" || fail "a 1ms interval was accepted (exit '${X}')"
{
    echo "interface: gc-lb"
    echo "vips:"
    echo "  - {address: ${VIP1}, port: ${PORT}, protocol: tcp, mode: nat, healthCheck: {service: app}, backends: [{address: ${BE}, port: 9001}]}"
} > "$CONFIG"
lb try
X=$(cat "${WORK}/exit-${CMDN}" 2>/dev/null)
[ "$X" = 1 ] && grep -q 'only applies to type grpc' "$LOG" && pass "service on a tcp probe is refused" || fail "service on a tcp probe: exit '${X}'"

echo ""
echo "summary: pass=${PASS} fail=${FAIL}"
[ "$FAIL" -eq 0 ]
