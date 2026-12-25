<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/social/rivora-banner-dark.png">
  <img src="docs/social/rivora-banner-light.png" width="840" alt="Rivora: Layer-4 load balancing in XDP, on bare metal or Kubernetes, with any CNI.">
</picture>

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

| Feature | What it does |
|---|---|
| **Three forwarding modes** | Full-NAT, L2 direct return and L3 direct return over IP-in-IP or GRE. |
| **IPv4 and IPv6** | TCP and UDP, fragments, VLAN tags and path-MTU errors. |
| **Weighted Maglev** | Consistent hashing with draining, stickiness and SYN rate limiting. |
| **Kubernetes** | `type: LoadBalancer`, address pools, ARP and NDP announcement and Gateway API L4 routes. |
| **BGP and BFD** | Active/active ECMP with health-gated host routes. |
| **Operable** | Reload without restart, restart adoption, Prometheus metrics, audit trail and a web console. |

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

## Support

Production use beyond 3 nodes (see the [Free Use Addendum](FREE-USE-ADDENDUM.md)) needs a paid commercial license ([pricing](https://zyvor.dev/pricing)); a 30-day trial key is available at <https://zyvor.dev/trial/start>. If it helps you, you can donate any amount you like: <https://rzp.io/rzp/utwdYh3>. A donation is voluntary and supports development and maintenance. It is not a purchase: it buys no support, SLA, features, priority or license, and it is not tax-deductible (Zyvor AI Labs Private Limited is a company, not a charity). Zyvor Enterprise (supported releases, SLAs, a named contact and enterprise features) is separate: sales@zyvor.dev.

## License and support

**Free, with no order** ([Rivora Free Use Addendum](FREE-USE-ADDENDUM.md)): evaluate on any number of nodes for 60 days (no production use), or run up to 3 nodes, production included. This applies where other text here says a paid order is needed.

Rivora is source-available under the **[Zyvor Production Licence v2.0](LICENSE)** (SPDX `LicenseRef-Zyvor-Production-2.0`; see [NOTICE](NOTICE)). Under the [Free Use Addendum](FREE-USE-ADDENDUM.md), evaluation is free for 60 days on any number of nodes (no production use), and use on up to 3 nodes for your own internal operations, production included, is free; beyond that a paid Order is needed.

**Price:** INR 29,699 per node per year incl. 18% GST in India; US$300 per node per year excl. tax elsewhere. Buy: [zyvor.dev/buy](https://zyvor.dev/buy). Orders of USD 5,000 or more and quotes are invoiced in USD through Skydo.

**Zyvor Enterprise** adds what production teams ask for: supported releases, deployment and upgrade guidance, priority incident triage, a named technical contact and 24x7 critical intake. Plans and terms: [docs/SUBSCRIPTION-MODEL.md](docs/SUBSCRIPTION-MODEL.md) · [Pricing](https://zyvor.dev/pricing?utm_source=github&utm_medium=rivora&utm_campaign=readme_license) · [sales@zyvor.dev](mailto:sales@zyvor.dev).

Report vulnerabilities privately per [SECURITY.md](SECURITY.md).
