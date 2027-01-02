# Changelog

Notable changes per release. How to move between releases:
[upgrade guide](website/docs/operations/upgrading.md).

## Unreleased

### Before you upgrade

- **The shared Maglev table is now 4,222,976 slots** (was 65,537): about 32 MiB of kernel memory per node,
  charged to `rivorad`'s memory limit on kernel 5.11 and later. `maglev_table` and `affinity_timeout_map`
  change size; both are rebuilt at start-up with their entries carried over. **Rolling back** needs
  `/sys/fs/bpf/rivora-lb` removed first: an older `rivorad` does not start on the larger maps.
- **A Service with `sessionAffinity: ClientIP` now honours `timeoutSeconds`** (3 hours unless set): a client
  keeps its backend while the endpoints change, so a new pod does not take over existing clients until they have
  been idle that long. The memory is per node. With several nodes behind BGP ECMP, a client whose connections
  land on different nodes can be remembered differently by each after endpoints change.
- **A UDP VIP without `healthCheck.type` or `healthCheck.port` is now probed over UDP**, not with a TCP
  connect. The UDP probe fails on an ICMP error; a silent or powered-off host passes. Backends shared with a
  TCP VIP keep the TCP connect. Set `type: tcp` to keep the old check.

### Fixed

- A new connection could be sent to a backend that had left its VIP, or was draining, because the flow
  remembered for its 5-tuple was followed after checking only the backend's health; a reused backend ID could
  send it to another VIP's backend. A TCP SYN is now always placed afresh, and a remembered flow is kept only
  while its backend is still one of the VIP's. So an established connection to a backend *removed* from a VIP
  (not merely draining) is now moved, and reset, even if another VIP still uses that backend. One new pinned
  map, `service_member_map`; no existing map changes shape.
- A node held about 63 VIPs, not the documented 4096: the next one made start-up fail while `rivoractl
  validate` passed. Past 1024 VIPs `affinity_timeout_map` would also have failed. All 4096 now fit when each
  has at most 10 backends ([capacity](website/docs/operations/configuration.md#capacity)), and `validate`
  refuses what does not fit.
- A reload or Kubernetes update that could not get a larger Maglev slice, or a new backend ID, left the VIP
  sending to backends it no longer had. The table is now always rebuilt over the current backends.
- BGP with `bfd: true` against a router that holds BGP down while BFD is down (FRR): BFD only started once
  BGP was established, so after `rivorad` died or lost the network the two waited for each other until the
  router was reset. BFD now starts with the peer.
- Gateway API status: route and listener conditions were never updated after they were first written (a
  route stayed `ResolvedRefs: False` after it was corrected).
- A Service without a `ServicePolicy` that shared pods with one that had a `healthCheck` could replace that
  probe with the default one, depending on which was reconciled last.
- Full NAT: with two VIPs sharing a backend address and port, a client using the same source port for both
  broke the first connection. The second now reaches the backend from another source port. New pinned maps
  `nat_port_map` and `nat_port_map6`; no existing map changes shape. An older `rivorad` does not restore such a
  port, so translated connections break on a rollback.
- `rivora-controller` gave a `LoadBalancer` Service one address whatever its IP families: `RequireDualStack`
  got IPv4 only, and an IPv6 Service on a mixed pool could get IPv4. It now assigns one per family in
  `spec.ipFamilies`, and replaces an address of a family the Service does not have. A `RequireDualStack`
  Service stays without a new address until both families are available. A Gateway and a Service with the
  same namespace and name no longer share an allocation.
- L2 speaker: a node that lost the speaker Lease (API server unreachable for about 10s) never stood for
  election again until `rivorad` restarted. Once every node had led, the Lease went stale and no node
  answered ARP or NDP for the VIPs. It now rejoins.
- BGP in Kubernetes: `bgp.routerId`, also the IPv4 next hop, is one value for the whole DaemonSet, so every node
  advertised the same next hop. Left empty it is now each node's own address (it was refused before). If you
  set it in a multi-node cluster, remove it.
- UDP Services were health-checked with a TCP connect to their UDP port, which marked every backend without a
  TCP listener there as down.
- `/metrics` failed to gather when a TCP and a UDP VIP shared an address, port and backend (a DNS Service).
  The `rivora_backend_*` metrics now carry a `protocol` label.

### Added

- `healthCheck.type: udp` with optional `send` and `expect`, in a static config and in `ServicePolicy`
  (apply the CRDs by hand).
- `vips[].affinityTimeout` (static config): the same memory for `sessionAffinity: clientIP`. Unset keeps the
  stateless behaviour. New pinned BPF maps only; no existing map changes shape.
- `rivorad -admin-state-file` (chart `rivorad.persistAdminState`) keeps operator drains and weight overrides
  across restarts. Off by default.
- `flowTableSize` (`rivorad -flow-table-size`, chart `rivorad.flowTableSize`) sizes the flow tables, 65536
  by default as before. On a change the pinned tables are rebuilt and their entries carried over.
- gRPC health checks over TLS: `healthCheck.type: grpcs`, in a static config and in `ServicePolicy`. The
  certificate is not verified; `host` sets the SNI. Apply the CRDs by hand before using it in Kubernetes.
- Passive outlier detection (off by default): a backend whose real TCP connections are refused or go
  unanswered is taken out of rotation for a while, without waiting for a probe. `outlierDetection` in a static
  config, `rivorad -outlier-detection` / chart `rivorad.outlierDetection` in Kubernetes. Adds
  `rivora_backend_ejected`. New pinned BPF maps only; no existing map changes shape.

## 0.2.0 - 2027-01-02

### Before you upgrade

- **Apply the CRDs by hand.** `ServicePolicy` and `BGPPeer` changed, and Helm never updates CRDs on upgrade.
- **Invalid `ServicePolicy` and `BGPPeer` values are now refused by the API server.** An object already stored
  with one was being ignored by `rivorad`; fix it (see the upgrade guide).

### Added

- Opt-in source NAT for full-NAT, so that backends that do not route back through the balancer (Kubernetes
  endpoints on other nodes) work: a VIP's `sourceNAT`, `ServicePolicy`'s `spec.sourceNAT`, the chart value
  `rivorad.sourceNAT` and the `rivorad -source-nat` flag. Backends then see the node's address, not the
  client's; `externalTrafficPolicy: Local` Services are never source-NATed.
- gRPC health checks (`healthCheck.type: grpc`), and per-VIP or per-`ServicePolicy` `interval`, `timeout`,
  `failThreshold` and `successThreshold`.
- CRD validation of durations, status ranges, probe fields per type, BGP communities and peer addresses.
- `linux/arm64` images alongside `linux/amd64`.
- The Helm chart as an OCI artifact: `oci://ghcr.io/zyvorai/charts/rivora`.

### Fixed

- With a backend down, some new connections were dropped although a healthy backend existed: the Maglev
  table is now built over the available backends only.

- The `rivorad` image exited at start-up: the kernel rejected its XDP program
  (`symbol "memcmp": unsatisfied program reference`).
- The chart defaulted to image tag `0.3.0`, which was never published.
- The `rivora` CLI's embedded chart now carries the release's own version.

### Changed

- The [Free Use Addendum](FREE-USE-ADDENDUM.md) was added to the licence terms.
- Built with Go 1.27.5; dependency updates, including security fixes.

## 0.1.0 - 2026-12-07

First tagged release: `amd64` images and `rivora` CLI binaries.

Known problems:

- The CLI's embedded chart asks for the unpublished image tag `0.3.0`; pass
  `--set image.rivorad.tag=0.1.0 --set image.controller.tag=0.1.0`.
- The `rivorad` source of this release has the construct behind the `memcmp` start-up failure listed above.
