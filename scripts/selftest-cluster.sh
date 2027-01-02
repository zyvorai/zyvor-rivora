#!/usr/bin/env bash
# Copyright 2027 Zyvor AI Labs · https://zyvor.dev
# SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
# ============================================================================
# selftest-cluster.sh — real traffic through Rivora on a multi-node cluster.
#
# A kind cluster (one control plane, two workers) with the chart installed, the
# rivorad and controller images built from this checkout, and a client container
# outside the cluster on the same network:
#
#   1. a LoadBalancer Service gets an address, and TCP and UDP reach backends on
#      both workers through it (so one of them is across nodes);
#   2. it is rivorad that carries the traffic, not kube-proxy;
#   3. a deleted backend pod is replaced without losing the Service;
#   4. the node that announces the address is stopped, and the other takes over;
#   5. BGP instead of ARP, against FRR: each node advertises itself as a next hop,
#      the router spreads clients over both, and drops one that stops.
#
# Needs docker, kind, kubectl and helm. Does not need root on the host.
#   KEEP=1        leave the cluster for inspection
#   SKIP_BUILD=1  use images already tagged ghcr.io/zyvorai/rivora-*:cluster-test
#   NODE_MEMORY=  memory limit for each kind worker (e.g. 900m), on a shared host
# Usage: ./scripts/selftest-cluster.sh
# ============================================================================
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLUSTER="${CLUSTER:-rivora-cluster-test}"
CLIENT="${CLUSTER}-client"
ROUTER="${CLUSTER}-frr"
FRR_IMAGE="quay.io/frrouting/frr:10.2.1"
TAG=cluster-test
AGNHOST="registry.k8s.io/e2e-test-images/agnhost:2.53"
PASS=0; FAIL=0
pass() { PASS=$((PASS + 1)); echo "  [pass] $1"; }
fail() { FAIL=$((FAIL + 1)); echo "  [FAIL] $1"; }
section() { echo ""; echo "=== $1 ==="; }
die() { fail "$1"; diagnose; echo ""; echo "summary: pass=${PASS} fail=${FAIL}"; exit 1; }

for tool in docker kind kubectl helm; do
    command -v "$tool" >/dev/null 2>&1 || { echo "selftest-cluster.sh needs $tool." >&2; exit 1; }
done

WORK="$(mktemp -d "${TMPDIR:-/tmp}/rivora-cluster.XXXXXX")"
export KUBECONFIG="${WORK}/kubeconfig"
k() { kubectl "$@"; }

diagnose() {
    echo "--- pods"; k get pods -A -o wide 2>/dev/null | grep -E 'rivora|web'
    echo "--- services"; k get svc web -o wide 2>/dev/null
    echo "--- rivorad"; k -n rivora-system logs daemonset/rivora-rivorad --tail=30 2>/dev/null
    echo "--- controller"; k -n rivora-system logs deployment/rivora-controller --tail=10 2>/dev/null
}

cleanup() {
    if [ -z "${KEEP:-}" ]; then
        docker rm -f "$CLIENT" "$ROUTER" >/dev/null 2>&1
        kind delete cluster --name "$CLUSTER" >/dev/null 2>&1
        rm -rf "$WORK"
    else
        echo "cluster kept: KUBECONFIG=${KUBECONFIG}"
    fi
}
trap cleanup EXIT

section "Setup"
if [ -z "${SKIP_BUILD:-}" ]; then
    for c in rivorad rivora-controller; do
        repo="ghcr.io/zyvorai/rivora-${c#rivora-}"
        docker build -q -f "${ROOT}/Dockerfile.${c}" -t "${repo}:${TAG}" "$ROOT" >/dev/null || die "build of ${c} failed"
    done
fi
cat >"${WORK}/kind.yaml" <<'EOF'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
  - role: control-plane
  - role: worker
  - role: worker
EOF
kind delete cluster --name "$CLUSTER" >/dev/null 2>&1
kind create cluster --name "$CLUSTER" --config "${WORK}/kind.yaml" --wait 180s >"${WORK}/kind.log" 2>&1 \
    || { tail -20 "${WORK}/kind.log"; die "kind could not create the cluster"; }
if [ -n "${NODE_MEMORY:-}" ]; then
    for n in $(kind get nodes --name "$CLUSTER" | grep -v control-plane); do docker update --memory "$NODE_MEMORY" --memory-swap "$NODE_MEMORY" "$n" >/dev/null; done
fi
kind load docker-image --name "$CLUSTER" "ghcr.io/zyvorai/rivora-rivorad:${TAG}" "ghcr.io/zyvorai/rivora-controller:${TAG}" >/dev/null \
    || die "could not load the images"
# A kind node has no BPF filesystem mounted; a systemd host does, and rivorad pins its maps there.
mount_bpffs() { # mount_bpffs <node>
    docker exec "$1" sh -c "mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf" || die "no bpffs on $1"
}
for n in $(kind get nodes --name "$CLUSTER"); do mount_bpffs "$n"; done
k label node "${CLUSTER}-worker" "${CLUSTER}-worker2" rivora-test/lb=true >/dev/null

# Addresses from the top of the kind network, well away from what docker hands out.
SUBNET=$(docker network inspect kind -f '{{range .IPAM.Config}}{{println .Subnet}}{{end}}' | grep -m1 '\.')
IFS=./ read -r o1 o2 o3 _ prefix <<<"$SUBNET"
[ "$prefix" -lt 24 ] && o3=$((o3 + (1 << (24 - prefix)) - 1)) # the last /24 of the subnet
POOL="${o1}.${o2}.${o3}.200-${o1}.${o2}.${o3}.210"

# rivorad runs on the workers only, so that stopping the announcing node leaves the API server up.
# sourceNAT: the backend may be on another node than the one announcing the address.
helm install rivora "${ROOT}/deploy/helm/rivora" -n rivora-system --create-namespace \
    --set "image.rivorad.tag=${TAG}" --set image.rivorad.pullPolicy=Never \
    --set "image.controller.tag=${TAG}" --set image.controller.pullPolicy=Never \
    --set rivorad.interface=eth0 --set rivorad.sourceNAT=true \
    --set-string 'rivorad.nodeSelector.rivora-test/lb=true' \
    --set controller.replicaCount=1 --set controller.podDisruptionBudget.enabled=false \
    --set 'addressPools[0].name=test' --set "addressPools[0].addresses[0]=${POOL}" \
    ${HELM_EXTRA:-} >"${WORK}/helm.log" 2>&1 || { cat "${WORK}/helm.log"; die "helm install failed"; }
k -n rivora-system rollout status daemonset/rivora-rivorad --timeout=120s >/dev/null || die "rivorad did not become ready"
k -n rivora-system rollout status deployment/rivora-controller --timeout=120s >/dev/null || die "the controller did not become ready"

k apply -f - >/dev/null <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: {name: web}
spec:
  replicas: 2
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      terminationGracePeriodSeconds: 1
      topologySpreadConstraints:
        - {maxSkew: 1, topologyKey: kubernetes.io/hostname, whenUnsatisfiable: ScheduleAnyway, labelSelector: {matchLabels: {app: web}}}
      containers:
        - name: web
          image: ${AGNHOST}
          args: [netexec, --http-port=8080, --udp-port=8081]
          readinessProbe: {httpGet: {path: /hostname, port: 8080}, periodSeconds: 2}
---
apiVersion: v1
kind: Service
metadata: {name: web}
spec:
  type: LoadBalancer
  selector: {app: web}
  ports:
    - {name: http, protocol: TCP, port: 80, targetPort: 8080}
    - {name: udp, protocol: UDP, port: 81, targetPort: 8081}
EOF
k rollout status deployment/web --timeout=180s >/dev/null || die "the backends did not become ready"
VIP=""
for _ in $(seq 1 60); do
    VIP=$(k get svc web -o jsonpath='{.status.loadBalancer.ingress[0].ip}' 2>/dev/null)
    [ -n "$VIP" ] && break
    sleep 1
done
[ -n "$VIP" ] && pass "the Service got an address: ${VIP}" || die "no address was assigned"
docker run -d --name "$CLIENT" --network kind --cap-add NET_ADMIN --entrypoint sleep "$AGNHOST" 3600 >/dev/null || die "no client container"
NODES=$(k get pods -l app=web -o jsonpath='{range .items[*]}{.spec.nodeName}{"\n"}{end}' | sort -u | wc -l | tr -d ' ')
[ "$NODES" = 2 ] && pass "the backends are on two different nodes" || fail "the backends are on ${NODES} node(s)"

# http_burst <n> -> one line per request: the pod that answered, or "fail"
http_burst() {
    docker exec "$CLIENT" sh -c "for i in \$(seq 1 $1); do curl -s --max-time 2 http://${VIP}/hostname || echo -n fail; echo; done"
}
udp_burst() {
    docker exec "$CLIENT" sh -c "for i in \$(seq 1 $1); do r=\$(echo -n hostname | nc -u -w 1 ${VIP} 81); echo \${r:-fail}; done"
}
# wait_http <seconds> -> until 10 requests in a row are answered
wait_http() {
    local end=$(($(date +%s) + $1))
    while [ "$(date +%s)" -lt "$end" ]; do
        [ "$(http_burst 10 | grep -c '^web-')" = 10 ] && return 0
        sleep 1
    done
    return 1
}
expect_all() { # expect_all <label> <n> <answers>
    local ok pods
    ok=$(echo "$3" | grep -c '^web-'); pods=$(echo "$3" | grep '^web-' | sort -u | wc -l | tr -d ' ')
    [ "$ok" = "$2" ] && pass "$1: ${ok}/$2 answered" || fail "$1: ${ok}/$2 answered"
    [ "$pods" = 2 ] && pass "$1: both backends answered" || fail "$1: ${pods} backend(s) answered"
}

section "1. traffic across nodes"
wait_http 60 || die "the address never answered"
expect_all TCP 100 "$(http_burst 100)"
expect_all UDP 40 "$(udp_burst 40)"

section "2. rivorad carries it"
# packets <node> -> packets rivorad on that node forwarded for the Service
packets() {
    local ip
    ip=$(docker inspect "$1" -f '{{.NetworkSettings.Networks.kind.IPAddress}}')
    docker exec "$CLIENT" curl -s --max-time 3 "http://${ip}:9871/metrics" | awk '/^rivora_vip_packets_total/ {s += $2} END {printf "%d", s}'
}
W1="${CLUSTER}-worker"; W2="${CLUSTER}-worker2"
P1=$(packets "$W1"); P2=$(packets "$W2")
if [ "$P1" -gt "$P2" ]; then ANNOUNCER="$W1"; SURVIVOR="$W2"; TOP=$P1; else ANNOUNCER="$W2"; SURVIVOR="$W1"; TOP=$P2; fi
[ "$TOP" -ge 100 ] && pass "rivorad on ${ANNOUNCER} counted ${TOP} packets" || fail "rivorad counted ${P1} and ${P2} packets"

section "3. a backend pod is replaced"
OLD=$(k get pods -l app=web -o jsonpath='{.items[0].metadata.name}')
k delete pod "$OLD" --wait=true >/dev/null
k rollout status deployment/web --timeout=120s >/dev/null || fail "no replacement pod"
wait_http 30 || fail "the address stopped answering"
ANSWERS=$(http_burst 100)
expect_all "after replacement" 100 "$ANSWERS"
echo "$ANSWERS" | grep -qx "$OLD" && fail "the deleted pod still answers" || pass "the deleted pod is gone"

section "4. the announcing node stops"
START=$(date +%s)
docker stop -t 1 "$ANNOUNCER" >/dev/null
if wait_http 90; then
    pass "${SURVIVOR} took over, answering again after $(($(date +%s) - START))s"
    n=$(http_burst 50 | grep -c '^web-')
    [ "$n" = 50 ] && pass "after takeover: 50/50 answered" || fail "after takeover: ${n}/50 answered"
else
    fail "no takeover within 90s"
fi

section "5. BGP against FRR"
docker start "$ANNOUNCER" >/dev/null
sleep 2
mount_bpffs "$ANNOUNCER" # gone with the restart
k wait --for=condition=Ready "node/${ANNOUNCER}" --timeout=120s >/dev/null || die "${ANNOUNCER} did not come back"
node_ip() { docker inspect "$1" -f '{{.NetworkSettings.Networks.kind.IPAddress}}'; }
# An eBGP router that accepts any rivorad on the kind network. Short timers, so that a dead
# node leaves in seconds without BFD; hash on ports, so that one client uses both nodes.
cat >"${WORK}/frr.conf" <<FRR
router bgp 65000
 no bgp ebgp-requires-policy
 bgp bestpath as-path multipath-relax
 neighbor rivora peer-group
 neighbor rivora remote-as 65001
 neighbor rivora timers 3 9
 bgp listen range ${SUBNET} peer-group rivora
 address-family ipv4 unicast
  maximum-paths 4
 exit-address-family
FRR
docker create --name "$ROUTER" --network kind --privileged \
    --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv4.fib_multipath_hash_policy=1 \
    --sysctl net.ipv4.conf.all.send_redirects=0 --sysctl net.ipv4.conf.default.send_redirects=0 \
    --entrypoint sh "$FRR_IMAGE" -c \
    'sed -i s/^bgpd=no/bgpd=yes/ /etc/frr/daemons; cp /tmp/frr.conf /etc/frr/frr.conf; /usr/lib/frr/frrinit.sh start; exec sleep 3600' \
    >/dev/null || die "no router container"
docker cp "${WORK}/frr.conf" "${ROUTER}:/tmp/frr.conf"
docker start "$ROUTER" >/dev/null || die "the router did not start"
ROUTER_IP=$(node_ip "$ROUTER")
helm upgrade rivora "${ROOT}/deploy/helm/rivora" -n rivora-system --reuse-values \
    --set rivorad.speaker=false --set bgp.enabled=true --set bgp.asn=65001 \
    --set "bgp.peers[0].address=${ROUTER_IP}" --set "bgp.peers[0].asn=65000" \
    >"${WORK}/helm.log" 2>&1 || { cat "${WORK}/helm.log"; die "helm upgrade failed"; }
k -n rivora-system rollout status daemonset/rivora-rivorad --timeout=180s >/dev/null || die "rivorad did not come back with BGP"

# next_hops -> the next hops the router has installed for the address
next_hops() {
    docker exec "$ROUTER" ip route show "${VIP}/32" | grep -oE 'via [0-9.]+' | awk '{print $2}' | sort | tr '\n' ' '
}
wait_hops() { # wait_hops <count> <seconds>
    local end=$(($(date +%s) + $2))
    while [ "$(date +%s)" -lt "$end" ]; do
        [ "$(next_hops | wc -w | tr -d ' ')" = "$1" ] && return 0
        sleep 1
    done
    return 1
}
WANT=$(printf '%s\n%s\n' "$(node_ip "$W1")" "$(node_ip "$W2")" | sort | tr '\n' ' ')
wait_hops 2 90
[ "$(next_hops)" = "$WANT" ] && pass "the router has both nodes as next hops: ${WANT}" || fail "next hops: '$(next_hops)', want '${WANT}'"
docker exec "$CLIENT" ip route replace "${VIP}/32" via "$ROUTER_IP" || die "cannot route the client through the router"
wait_http 60 || fail "no answer through the router"
B1=$(packets "$W1"); B2=$(packets "$W2")
expect_all "TCP through the router" 100 "$(http_burst 100)"
A1=$(packets "$W1"); A2=$(packets "$W2")
[ $((A1 - B1)) -gt 0 ] && [ $((A2 - B2)) -gt 0 ] && pass "both nodes carried some of it (+$((A1 - B1)) and +$((A2 - B2)) packets)" \
    || fail "packets: +$((A1 - B1)) and +$((A2 - B2))"

docker stop -t 1 "$ANNOUNCER" >/dev/null
wait_hops 1 60 && pass "the router dropped the stopped node" || fail "next hops after stopping a node: $(next_hops)"
wait_http 60 || fail "no answer after the node stopped"
n=$(http_burst 50 | grep -c '^web-')
[ "$n" = 50 ] && pass "after the node loss: 50/50 answered" || fail "after the node loss: ${n}/50 answered"

[ "$FAIL" -gt 0 ] && { diagnose; docker exec "$ROUTER" vtysh -c 'show bgp summary' -c 'show bgp ipv4 unicast'; }
echo ""
echo "summary: pass=${PASS} fail=${FAIL}"
[ "$FAIL" -eq 0 ]
