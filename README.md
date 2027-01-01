<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo/nos-horizontal-dark.svg">
    <img src="docs/assets/logo/nos-horizontal.svg" alt="NOS" width="420">
  </picture>
</p>

# NOS — a network operating system built from scratch in Rust

NOS is a multi-process router operating system: one OS process per routing
protocol/component (BGP, OSPF, OSPFv3, LACP, LLDP, EVPN/VXLAN forwarding,
interface/RIB reconciliation, ...), talking over mutually authenticated
**post-quantum** TLS Unix-socket IPC, applying reconciled state to a real
Linux kernel (`rtnetlink`, VRFs, bridges, bonds, VXLAN). `nos-watchdogd`
supervises every other process and is also the internal certificate
authority.

Architecture and protocol internals: [`docs/architecture/`](docs/architecture/README.md).
Using a router (concepts, shell, REST): [`docs/`](docs/README.md).
Contributing: [`CONTRIBUTING.md`](CONTRIBUTING.md); security reports: [`SECURITY.md`](SECURITY.md); [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md). Coding agents: see
[`CLAUDE.md`](CLAUDE.md). This file only orients a human and gets a router
running.

## Features

- **BGP-4** (RFC 4271): RFC 2385 (MD5) / RFC 5925 (TCP-AO) session auth,
  RFC 5082 GTSM, RFC 4456 route reflection, RFC 7947 route-server
  transparency, RFC 6793 four-octet ASNs, RFC 7606 error handling,
  MRAI pacing, route flap damping.
- **EVPN/VXLAN** (RFC 7432): MAC/IP, flood and IP prefix routes, symmetric
  IRB, multi-homing with DF election, MAC mobility, IGMP/MLD proxy and routed
  multicast (OISM): [EVPN/VXLAN](docs/protocols/evpn-vxlan.md).
- **OSPFv2** (RFC 2328) and **OSPFv3** (RFC 5340): Hello/DBD/LSR/LSU/LSAck,
  DR/BDR election, SPF + LFA (RFC 5286) backup paths, ABR/ASBR, RFC 5709 /
  RFC 7166 (RFC 7474) authentication.
- **IS-IS** (ISO 10589): levels 1 and 2, IPv4 and IPv6, segment routing, LFA:
  [IS-IS](docs/protocols/isis.md).
- **Routed multicast** (IGMP, MLD, PIM-SM, PIM-SSM) and **VRRPv3**:
  [multicast](docs/protocols/multicast.md), [VRRP](docs/protocols/vrrp.md).
- **Services and monitoring**: DHCP client and relay, NTP/NTS, DNS resolver, zero-touch
  provisioning, ping/traceroute/mtr, sFlow, port mirroring:
  [System](docs/protocols/system.md).
- **LACP** (IEEE 802.1AX) and **LLDP** (IEEE 802.1AB), each a real
  from-scratch protocol implementation over raw `AF_PACKET` sockets.
- **RPL** — an imperative routing-policy language for BGP import/export
  filtering (community/AS-path/prefix-list matching and rewriting).
- **REST API** (`nos-restd`) with a generated OpenAPI document and Swagger
  UI, config-tree-as-URL transactions, mutual TLS.
- **Post-quantum mutual TLS everywhere** (`nos-pki`): hybrid ML-KEM key
  exchange, ML-DSA-65 IPC certificates, no classical fallback.
- **Spanning tree** (RSTP, MSTP, Rapid-PVST+), VLAN switching and SVIs,
  port aggregation, IGMP/MLD snooping: [L2 switching](docs/protocols/l2-switching.md),
  [STP](docs/protocols/stp.md).
- **BFD** ([BFD](docs/protocols/bfd.md)), **IPv6 router advertisements**
  ([RA](docs/protocols/radv.md)), **access lists** and BGP flowspec
  enforcement ([ACL](docs/protocols/acl.md)).
- **L3VPN and labeled unicast** (MPLS), RPKI, BMP, flowspec: in
  [BGP](docs/protocols/bgp.md). **Segment routing**: in OSPF, OSPFv3 and IS-IS.
  Static routes and VRFs: [routing tables](docs/protocols/routing-tables.md).
- **Management**: ssh login through PAM ([SSH](docs/ssh-access.md)),
  RESTCONF with a YANG model ([RESTCONF](docs/restconf.md)), RADIUS and
  TACACS+ login with accounting ([AAA](docs/protocols/aaa.md)), structured
  log collection with syslog export ([System](docs/protocols/system.md)).

The component list is the Components table in [`CLAUDE.md`](CLAUDE.md).

## Quick start

Requires Docker.

```sh
# get or build the production container (nos-os) first: docs/install.md
docker compose up -d watchdog              # start the router (nos-watchdogd + its daemons)
docker compose run --rm cli                # interactive shell, against the running router
```

- The image is built by [nos-os](https://github.com/nos-n2o/nos-os), not here (there is no `Dockerfile`).
- `make docker-build` builds nos-os' dev container (shell, dev flags, test stubs, `pamtester`) as `nos:local` for `nos-e2e`.
- Host requirements, interfaces and a first BGP session: [`docs/install.md`](docs/install.md).

The shell prompts `login:`/`password:`. On first boot with no configured
users it seeds `admin`/`admin` — change it (see
[Install: first login](docs/install.md#first-login)).

## A minimal config example

```
configure test
edit bgp instance my-instance
set asn 65000
set router-id 1.1.1.1
top
commit
show bgp summary
```

User documentation (concepts, the `nos` shell, the REST API and how they map to each other) is in [`docs/`](docs/README.md).
See [`docs/cli.md`](docs/cli.md) for the full command reference.

## Build natively

- Install Rust through `rustup`: it picks the pinned toolchain (`rust-toolchain.toml`) from `rust-toolchain.toml`.
- `cargo build --workspace` builds every daemon and the `nos` shell; `make check` runs build + fmt + clippy + test.
- `make` runs cargo through the mbx build cache (`~/.cache/nos-mbx`, shared by every checkout; `make MBX=0` bypasses it); see [development](docs/architecture/development.md#mbx-build-cache-1992).
- A host with a different `rustc` and no rustup runs `make check` inside the `nos-ci` image instead (`make ci-image`); details in [`docs/architecture/development.md`](docs/architecture/development.md).
- Running the daemons for real needs Linux >= 6.3 (the watchdog sets MDWE on itself and every daemon inherits it, #1210), capabilities and kernel modules (`make e2e-preflight` checks them); the e2e harness needs Docker and the built dev image (`make docker-build`).

## Development

```sh
make check   # build + fmt + clippy + test — run before pushing
make help    # list every Make target (deny, audit, sast, miri, coverage, mutants, ...)
```

Everything here only proves the pure logic is correct. Features that touch
a real kernel or a real multi-daemon IPC round trip are verified against
real Docker containers instead:

```sh
cargo run -p nos-e2e -- up established   # needs `make docker-build`; bring up two routers, wait for BGP to establish
cargo run -p nos-e2e -- all              # every verification phase (see tools/e2e)
```

`tools/bench-bgp.sh` benchmarks `nos-bgpd` against GoBGP/BIRD/FRR on the
same load. See [`CONTRIBUTING.md`](CONTRIBUTING.md) and
[`docs/architecture/development.md`](docs/architecture/development.md) for CI
details and the rest of the tooling.

## Repository layout

The Components table in [`CLAUDE.md`](CLAUDE.md) lists every crate and what it does.

## Status

Actively developed. Every protocol feature is verified against real Docker
containers and a real Linux kernel by `nos-e2e` (see "Development" above),
not unit tests alone — this is not a claim of production-readiness.

## Licence

GPL-3.0 — see [`LICENSE`](LICENSE). Reporting a vulnerability: [`SECURITY.md`](SECURITY.md). Community rules: [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).
