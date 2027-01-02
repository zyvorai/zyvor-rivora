---
sidebar_position: 5
---

# ServicePolicy: per-Service tuning

Kubernetes' Service API has no field for how a load balancer should probe its
backends, throttle clients or weight endpoints. A `ServicePolicy` fills that gap
for one Service, in the Service's namespace:

```yaml
apiVersion: rivora.zyvor.dev/v1alpha1
kind: ServicePolicy
metadata:
  name: web
  namespace: shop
spec:
  targetRef:
    name: web                  # a Service in this namespace
  healthCheck:                 # replaces the default TCP connect
    type: http
    path: /healthz
    expectStatus: "200-299"
  rateLimit:                   # per source address, new TCP connections (SYNs)
    perSourcePacketsPerSecond: 50
    burst: 100
  sourceNAT: true              # endpoints on other nodes reply via the announcing node
  weights:                     # relative shares of new connections
    default: 1
    nodes:
      big-node-1: 4
      big-node-2: 4
  bgp:                         # only with rivorad's BGP speaker
    communities: ["65001:7"]   # added to this Service's route
    peers: [10.0.1.1]          # send it only to this peer (default: every peer)
```

Every field is optional; a setting you leave out keeps its default, so a policy
that only sets `healthCheck` changes only that.

## What each setting does

- **`healthCheck`** is the same probe a static config's `healthCheck` takes (see
  [the runbook](../operations/runbook.md)): `tcp`, `http`, `https`, `grpc`, `grpcs` (gRPC over TLS) or `udp`
  (unset: `udp` for a UDP port, else `tcp`), for `udp` `send` and `expect`, an optional probe `port`, for `http`/`https` a `path`, `host` and `expectStatus`, and for `grpc`/`grpcs` a
  `service` (`grpcs` also takes `host`). `https` and `grpcs` skip certificate verification; `host` is also TLS SNI. `interval`, `timeout`, `failThreshold` and
  `successThreshold` override `rivorad`'s `-health-*` flags for this Service:

  ```yaml
  healthCheck: {type: grpc, service: shop.Cart, interval: "1s", timeout: "500ms", failThreshold: 3}
  ```

  Helm never upgrades CRDs: `kubectl apply -f deploy/helm/rivora/crds/` before using these fields on an
  existing install, and run a `rivorad` that includes them. The published `0.1.0` images predate them.
- **`rateLimit`** caps how fast **one source address** may open new TCP
  connections (SYN packets) to this Service's VIPs. It **replaces** the node-wide
  `-rate-limit` for these VIPs, in either direction: a generous policy exempts a
  Service from a tight node-wide limit, and a Service without one follows the
  node-wide limit. Established connections and UDP are not limited. Like the
  node-wide limit, each CPU keeps its own bucket, so the configured rate is divided
  by the CPU count.
- **`sourceNAT`** [source-NATs](../core-concepts/forwarding-modes.md#source-nat-sourcenat) this Service's
  connections, so endpoints on other nodes reply through the announcing node. They then see that node's address
  instead of the client's. Unset follows the chart's `rivorad.sourceNAT` (default `false`). It is ignored,
  with a warning, on a Service with `externalTrafficPolicy: Local`.
- **`weights`** gives an endpoint the weight of the **node it runs on**
  (`nodes[name]`), else `default`, else 1. Weights are relative (4 gets four times
  the new connections of 1) and range 1 to 1000. Pod IPs are ephemeral, so weights
  key on the stable thing an endpoint carries, its node. To take a node out of
  rotation, drain it rather than weighting it to 0.
- **`bgp`** tunes the route advertised for this Service's VIPs when BGP is on:
  `communities` are added to the speaker's own, and `peers` (by address) limits which of
  the BGP peers the route is sent to, so a Service can be carried by one rack's router or
  one upstream only. See [BGP](../operations/bgp.md#sending-a-route-to-only-some-peers)
  for how, and what a name that is not a running peer does.

## Rules worth knowing

- **One policy per Service.** If several target the same Service, the **oldest**
  applies (then the lowest name) and the rest are logged as ignored, so adding a
  second policy never changes what is in force.
- **Invalid values are refused at apply time.** The CRD checks types, durations (at least 100ms),
  status ranges, BGP communities and peer addresses, and which probe fields go with which type. On
  Kubernetes 1.24 the rules that need CEL (the 100ms minimum, the range order and the
  field/type combinations) are not enforced by the API server.
- **An invalid policy applies nothing.** A typo in one field must not leave the
  others half-applied with the intended safeguard missing, so `rivorad` logs the
  problem (once per edit) and the Service keeps its defaults.
- **A backend shared by two Services is probed once.** A Service with no `healthCheck`
  of its own follows the other's. If both set one and they differ, the VIP that sorts
  first (by address, port and protocol) decides. Give both the same probe, or keep such
  Services on one policy.
- Only Services are supported as a target. Gateway API routes are not covered.

## Enabling it

The Helm chart installs the CRD and turns it on (`servicePolicy.enabled`, default
`true`), which adds the RBAC and passes `-service-policy=true` to `rivorad`.

**Helm installs a chart's CRDs only on first install, never on upgrade.** If you are upgrading
from a release that predates ServicePolicy, apply the CRD yourself first:

```sh
kubectl apply -f deploy/helm/rivora/crds/servicepolicy-crd.yaml
```

If you forget, `rivorad` checks at start-up, logs `ServicePolicy is disabled: the CRD is not
installed`, and carries on serving Services without policies (an informer on a CRD the cluster
does not serve would otherwise never sync and stall every Service). Restart it after applying the
CRD.

The same rate limit is available to static configs as a VIP's `rateLimit` block
(`config/examples/vip-rate-limit.yaml`).
