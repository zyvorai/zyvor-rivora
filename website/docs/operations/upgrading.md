---
sidebar_position: 8
title: Upgrading
---

# Upgrading

Read the [changelog](https://github.com/zyvorai/rivora/blob/main/CHANGELOG.md) for every release between yours
and the target. Then, in this order: **CRDs first, chart second.**

## 1. Apply the CRDs

**Helm installs CRDs on the first `helm install` only.** `helm upgrade`, `rivora upgrade` and `helm rollback`
never change them, and nothing warns you that they are old.

From the published chart (releases after 0.1.0):

```sh
helm show crds oci://ghcr.io/zyvorai/charts/rivora --version <version> | kubectl apply -f -
```

Or from a checkout of the release tag:

```sh
kubectl apply -f deploy/helm/rivora/crds/
```

`kubectl` may warn that a CRD lacks the `last-applied-configuration` annotation, because Helm created it. It
adds the annotation and carries on.

## 2. Upgrade the release

```sh
helm upgrade rivora oci://ghcr.io/zyvorai/charts/rivora --version <version> \
  --namespace rivora-system -f my-values.yaml
```

Pass the same values you installed with (`helm get values rivora -n rivora-system` shows them). Avoid
`--reuse-values` across versions: it drops defaults that the new chart adds. With the CLI, run the new
release's binary: `rivora upgrade --set rivorad.interface=<if> ...`.

Then watch the DaemonSet, which rolls one node at a time:

```sh
kubectl rollout status daemonset/rivora-rivorad -n rivora-system
```

A restarted `rivorad` adopts what the BPF maps still hold. If a release changes the shape of a map, the
changelog says so.

## A larger Maglev table

`maglev_table` grows from 65,537 to 4,222,976 slots and `affinity_timeout_map` from 1,024 to 4,096 entries.
`rivorad` rebuilds both pinned maps at start-up and carries their entries over, so VIPs and connections are
kept. Allow about 32 MiB more memory per node.

An older `rivorad` refuses to start on the larger maps. Before rolling back, on each node stop `rivorad`, run
`rivorad -detach` if it uses `-persist-datapath`, and remove `/sys/fs/bpf/rivora-lb`. Connection affinity and
counters are lost.

## Source NAT (new, off by default)

Nothing changes unless you turn it on. No BPF map changed shape. To use
[`sourceNAT`](../core-concepts/forwarding-modes.md#source-nat-sourcenat):

- Apply the CRDs first, or the API server drops `ServicePolicy`'s `sourceNAT` field.
- Upgrade `rivorad` on every node before setting it in a static config: an older one ignores the key.
- The node needs nf_tables NAT and conntrack.
- Before rolling back to a release without it, turn it off and let `rivorad` apply that, then remove the
  table with `nft delete table inet rivora_snat` on each node. With `-persist-datapath`, also run
  `rivorad -detach` once: an older `rivorad` does not manage the ingress link.

## From 0.1.0

- `ServicePolicy` gained gRPC probes and probe timing, and `ServicePolicy` and `BGPPeer` gained validation.
  Apply the CRDs, or the API server drops or refuses the new fields.
- No BPF map changed shape.
- **Check your policies.** A value the new CRDs refuse was already being ignored: `rivorad` logs
  `ServicePolicy not applied, the Service keeps its defaults`, naming the policy.

  ```sh
  kubectl logs -n rivora-system daemonset/rivora-rivorad | grep 'not applied'
  ```

  That command reads one pod; check the others too if your policies changed recently. On Kubernetes 1.30 and
  later an object with a bad value can still be updated while the bad field is left alone. On older versions
  any update to it must fix the field.
- On Kubernetes 1.24 the API server ignores CEL rules, so the 100ms minimum, the status range order and the
  probe field/type combinations are checked by `rivorad` only.

## Rolling back

`helm rollback rivora <revision> -n rivora-system` restores the workloads, not the CRDs. Newer CRDs are fine to
leave in place. An older `rivorad` does not apply a policy that uses a setting it does not know, such as
`type: grpc`.
