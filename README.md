<div align="center">

<img src="docs/assets/hero.svg" width="100%" alt="Rivora: Layer-4 load balancing in XDP, on bare metal or Kubernetes, with any CNI.">

<p align="center"><b>A <code>type: LoadBalancer</code> for bare metal and Kubernetes that does its forwarding in the kernel.</b></p>

[![CI](https://github.com/zyvorai/zyvor-rivora/actions/workflows/ci.yml/badge.svg)](https://github.com/zyvorai/zyvor-rivora/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/zyvorai/zyvor-rivora?label=release&color=0071e3)](https://github.com/zyvorai/zyvor-rivora/releases)
[![License: Zyvor Production Licence v2.0](https://img.shields.io/badge/license-Zyvor_Production_Licence_v2.0-0071e3)](LICENSE)

[Quickstart](#quickstart) &nbsp;·&nbsp; [Documentation](https://zyvorai.github.io/zyvor-rivora/) &nbsp;·&nbsp; [Overview](docs/OVERVIEW.md) &nbsp;·&nbsp; [Limitations](website/docs/core-concepts/limitations.md)

</div>

![One daemon per node; the kernel does the forwarding](docs/ux/readme-how-it-works.jpg)

A Layer-4 load balancer that forwards in the kernel before the network stack sees the packet, on any CNI or on bare metal from a YAML file.

## Quickstart

Rivora needs a real Linux kernel (XDP/eBPF; TCX for full-NAT needs 6.6+) and root. From a Mac, see [the remote path](docs/OVERVIEW.md#building-and-testing).

```sh
git clone https://github.com/zyvorai/zyvor-rivora.git
cd zyvor-rivora
make bpf build                      # bpf/*.o and bin/*
sudo ./bin/rivora-doctor            # confirm the host is ready
sudo ./bin/rivorad -config config/examples/single-vip.yaml -bpf-dir bpf
./bin/rivoractl status
```

Edit the interface and addresses in the example first. On Kubernetes, install with the `rivora` CLI or the Helm chart: [Kubernetes](docs/OVERVIEW.md#kubernetes).

The API listens on `127.0.0.1:9870`, unauthenticated and plain HTTP, until you configure keys and TLS. [Securing the API](docs/OVERVIEW.md#securing-the-api)

## What you get

<table>
<tr>
<td width="50%" valign="top">

**Three forwarding modes**<br>
Full-NAT, L2 direct return and L3 direct return over IP-in-IP or GRE.

</td>
<td width="50%" valign="top">

**IPv4 and IPv6**<br>
TCP and UDP, fragments, VLAN tags and path-MTU errors.

</td>
</tr>
<tr>
<td width="50%" valign="top">

**Weighted Maglev**<br>
Consistent hashing with draining, stickiness and SYN rate limiting.

</td>
<td width="50%" valign="top">

**Kubernetes**<br>
`type: LoadBalancer`, address pools, ARP and NDP announcement and Gateway API L4 routes.

</td>
</tr>
<tr>
<td width="50%" valign="top">

**BGP and BFD**<br>
Active/active ECMP with health-gated host routes.

</td>
<td width="50%" valign="top">

**Operable**<br>
Reload without restart, restart adoption, Prometheus metrics, audit trail and a web console.

</td>
</tr>
</table>

No L7 routing, by design. In Kubernetes only full-NAT is supported.

## Documentation

| Topic | Pages |
|---|---|
| Start | [Overview](docs/OVERVIEW.md) · [Quickstart](website/docs/getting-started/quickstart.md) |
| Concepts | [Architecture](website/docs/core-concepts/architecture.md) · [Forwarding modes](website/docs/core-concepts/forwarding-modes.md) |
| Operate | [Configuration](website/docs/operations/configuration.md) · [Runbook](website/docs/operations/runbook.md) · [BGP](website/docs/operations/bgp.md) |
| Project | [Roadmap](website/docs/roadmap.md) · [Security](SECURITY.md) |

## Maturity

> **Pre-1.0, and honest about it.** The single-node dataplane, IPv4 and IPv6, all three forwarding modes,
> BGP and the operational features above are implemented and verified by the selftests on a real kernel. The
> Kubernetes Service and IPAM path, KubeVirt and external backends were verified on a live cluster in the early
> releases. **Not yet verified on a real cluster:** the Gateway API traffic path, `ServicePolicy`, `BGPPeer`,
> `externalTrafficPolicy: Local` and restart adoption in Kubernetes mode (tests use fake clients). **Not yet
> verified against a real router:** BGP is tested against gobgp only. **Not measured:** performance.
> **Not possible by design:** L7 routing (`HTTPRoute`, `GRPCRoute`, `TLSRoute`). See
> [Limitations](website/docs/core-concepts/limitations.md) for the complete list.

## Licence

**Free** on up to 3 nodes for your own use, production included.\
**Free to evaluate** for 60 days on any number of nodes (not for production).\
**Anything else** needs a paid order: [pricing](https://zyvor.dev/pricing) · sales@zyvor.dev

Source-available under the [Zyvor Production Licence v2.0](LICENSE) with the
[Free Use Addendum](FREE-USE-ADDENDUM.md). Those files are the terms; this is a summary.
Earlier releases keep the licence they shipped with.

A 30-day trial key is available from sales@zyvor.dev.

Report vulnerabilities privately per [SECURITY.md](SECURITY.md).
