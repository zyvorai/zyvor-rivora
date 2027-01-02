#!/usr/bin/env bash
# Copyright 2027 Zyvor AI Labs · https://zyvor.dev
# SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
#
# selftest-image.sh IMAGE — start a rivorad image and require that the kernel accepts its BPF
# objects: both are loaded (a full-NAT VIP needs tc_nat.o too) and attached. Needs Docker and a
# Linux kernel. Everything stays inside the container: its own network namespace and its own bpffs.
set -euo pipefail

image=${1:?usage: selftest-image.sh IMAGE}
name="rivora-image-test-$$"
work=$(mktemp -d)
cleanup() {
    docker rm -fv "$name" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT

cat > "$work/config.yaml" <<'YAML'
interface: eth0
apiListen: 127.0.0.1:9870
vips:
  - address: 198.51.100.100
    port: 80
    protocol: tcp
    mode: nat
    backends:
      - address: 198.51.100.11
        port: 8080
YAML
chmod 755 "$work"
chmod 644 "$work/config.yaml"

# Copied in rather than bind-mounted, so this also works against a remote Docker engine.
docker create --name "$name" --privileged \
    --mount type=volume,dst=/sys/fs/bpf,volume-driver=local,volume-opt=type=bpf,volume-opt=device=bpffs \
    "$image" -config /config.yaml >/dev/null
docker cp "$work/config.yaml" "$name:/config.yaml"
docker start "$name" >/dev/null

for _ in $(seq 1 30); do
    logs=$(docker logs "$name" 2>&1)
    if grep -q 'attached' <<<"$logs" && [ "$(docker inspect -f '{{.State.Running}}' "$name")" = true ]; then
        sleep 2
        if [ "$(docker inspect -f '{{.State.Running}}' "$name")" = true ]; then
            echo "$logs"
            echo "PASS: $image loaded and attached its BPF programs"
            exit 0
        fi
    fi
    [ "$(docker inspect -f '{{.State.Running}}' "$name")" = true ] || break
    sleep 1
done
docker logs "$name" 2>&1
echo "FAIL: $image did not load and attach its BPF programs" >&2
exit 1
