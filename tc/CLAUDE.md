# nos-tc — hand-encoded Linux tc

A leaf crate (only `netlink-sys`, no NOS dependencies, like `nos-l2-socket`): the tc messages `netlink-packet-route` cannot build (`gact`, `skbedit`, `fw`, chains, action cookies, stats dumps), encoded by hand and sent on a plain `NETLINK_ROUTE` socket. Used by `nos-fdbd`, `nos-interfaced`, `nos-ribd` and `nos-acld`.

## API

- `Request`: `Clsact { ifindex }` (exclusive: tolerate `EEXIST`), `AddFilter(Filter)`, `DelFilter { .., prio, protocol, handle }` (`handle == 0` deletes the whole priority), `FlushChain` (`RTM_DELCHAIN`: every filter of the chain goes; `ENOENT` if it has none).
- `Filter { ifindex, hook, chain, prio, protocol, handle, kind, actions, replace }`:
  - `chain == 0` sends **no** `TCA_CHAIN`, so the fdb/interfaced messages stay byte-identical.
  - `replace` adds `NLM_F_REPLACE`: the same handle at the same chain/prio is swapped in place (one RCU swap).
  - `Protocol::Ip`/`Ipv6` also send `TCA_FLOWER_KEY_ETH_TYPE`: flower ignores every L3 key without it.
  - `Protocol::Dot1Q` (0x8100, tagged frames only; untagged traffic never matches) also sends `KEY_ETH_TYPE`; it is the only protocol `FlowerKeys.vlan_id` (`0..=4094`, host-order u16, kernel-proven) accepts, and refuses any L3/L4 key alongside (`KEY_VLAN_ETH_TYPE` is not modelled). `Protocol::Dot1Ad` (0x88a8, S-tag, #895) follows the same rules (kernel-proven). `Protocol::MplsUc` + `mpls_label` (#2072): the same.
  - `Kind::Flower(FlowerKeys)` (all `None` = match-all: `matchall` cannot replace in place) or `Kind::Fw { mask }`.
  - An exact port (`min == max`) uses the `TCP_*`/`UDP_*` key (needs `ip_proto` 6 or 17); a range uses `PORT_*_MIN/MAX` (the kernel wants min below max).
- `Action { kind, cookie }`: `Gact(Verdict)`, `Skbedit { mark, mask, verdict }`, `Sample { rate, trunc, group }` (`act_sample`, always `pipe`; the kernel hands the cookie to psample), `Police { rate, burst, unit: Bytes|Packets, index }` (exceed drops, conform `pipe`; neither may be 0; non-zero `index` shared by filters, #2064: [drivers](../docs/architecture/linux-drivers.md)), `Mirred { ifindex }` (egress redirect, `TC_ACT_STOLEN`, ifindex non-zero), `Mirror { ifindex }` (egress mirror, `pipe`, #1777), `PoliceStorm { rate, burst, unit }` (#1778: within the rate `continue`, the excess `pipe`s to the next action, a `Gact(Shot)` with its own cookie that counts the drops; kernel-proven) or `Classify` (`skbedit priority` + mark, #1804) or `Pedit(Pedit::Dscp { value <= 63, family })` (the IPv4 form also emits an `act_csum` entry, so it takes two table slots). `Verdict::GotoChain(n)` is `TC_ACT_GOTO_CHAIN | n`, `n < 2^28`; `Verdict::Unspec` is `TC_ACT_UNSPEC`: matched and counted, the next filter runs. A cookie is at most 16 bytes.
- Qdiscs (#1804): `AddQdisc` (always replace; `Ets`, `Tbf`, `FqCodel` #2067), `DelQdisc`, `dump_classes() -> Vec<ClassStats>`, `dump_qdiscs()` (`fq_codel` marks; this device), `FlowerKeys.vlan_prio`; details in `docs/architecture/linux-drivers.md`.
- `FlowerKeys.eth_src` (same shape as `eth_dst`) and `eth_type` (#1595): `eth_type` is a raw EtherType sent only with `Protocol::All` (kernel-proven); any other protocol refuses it.
- `FlowerKeys.ip_ttl: Some(n)` matches the IPv4 TTL / IPv6 hop limit exactly (#1540). `FlowerKeys.ip_tos: Some(dscp)` matches the DSCP (ECN masked out). Flower has no flow-label key: refuse it upstream.
- Fall-through facts (spike, #563): a miss inside a `goto chain` target ends classification; an `Unspec` filter falls through to the next filter of its chain ([drivers](../docs/architecture/linux-drivers.md)).
- `encode` refuses (`InvalidInput`) what the kernel would reject less clearly: long cookie, chain ≥ 2^28, inverted range, exact port without tcp/udp, prefix too long, police rate or burst 0, DSCP over 63, a VLAN or MPLS key out of range, without its protocol or with an L3/L4 key, mirred ifindex 0.
- `send(&Request, tolerate)` and `dump(ifindex, hook, chain) -> Vec<FilterStats>` **block**: call them from `spawn_blocking`.
- psample (generic netlink, hand-decoded, #544): `psample()` (`ENOENT` until the module loads; `user_cookie` says the kernel passes the cookie), `SampleSocket::open` (`CAP_NET_ADMIN`), blocking `recv() -> Vec<Sample { group, in_ifindex, out_ifindex, cookie, data, rate, orig_size }>` (`rate`/`orig_size` 0 when absent, #1800; `ENOBUFS` = drops, socket usable).
- `FilterStats`: one row per **action** (`chain, prio, handle, action, cookie, packets, bytes`); `TCA_STATS_PKT64` wins over the 32-bit `gnet_stats_basic` count. A missing chain dumps as an empty list.

## Priorities in use (chain 0, first match wins)

| Owner | Hook | Prio | What |
|---|---|---|---|
| `nos-fdbd` | VXLAN ingress and egress | 1, 2 | `flower ip_proto 2` + `gact drop` (IGMP, protocol `ip`), `flower ip_proto 58 icmp_type 130` + `gact drop` (MLD query, `ipv6`): on ingress before the marks, whose `pipe` ends the classification (#1753) |
| `nos-fdbd` | VXLAN ingress | 3, 4 | `flower enc_src_ip` + `skbedit mark` (peers, catch-all) |
| `nos-fdbd` | VXLAN ingress | 5, 6 | OISM IPMG relay (#1834): `flower dst_mac` link-local multicast + `gact ok`, then `flower dst_mac enc_src_ip` + `mirred egress mirror` into the SBD's second device |
| `nos-fdbd` | segment port egress | 1, 2 | `fw` + `gact drop` (local bias, DF) |
| `nos-interfaced` | bridge port ingress | 1 | `flower dst_mac` + `gact drop`, protocol 802.2 |
| `nos-interfaced` | bond egress / member ingress (#895) | 3 | `flower vlan_id` + `mirred` redirect / `gact drop` |
| `nos-interfaced` | VRRP macvlan ingress (#1766) | 5, 6, 7 | `flower dst_ip` + `gact drop` (IPv4), ND `icmp_type 135/136` + `gact ok`, `dst_ip` + drop (IPv6): accept-mode off |
| `nos-qosd` (#1804) | ingress | 9 | `flower` `ip_tos` (or `vlan_prio`) + `Classify` (mark byte 3, `0xFF000000`), `Unspec` |
| `nos-qosd` (#1804) | egress | 20..23 | keyless priority reset, `fw` on the class mark sets it (`Classify`), `fw` + `Pedit::Dscp` (v4, v6): `Unspec` |
| `nos-acld` flowspec (#561, part B) | ingress | 10..97 | one flower prio per rule, directly in chain 0 (a `goto chain` miss would skip the ACL); a stopping rule jumps to chain 999, which jumps to the live ACL chain |
| `nos-ribd` label guard (#2072) | ingress | 98, 99 | `mpls_uc`: `gact ok` per label given to the eBGP peer, then drop |
| `nos-acld` sFlow (#1800) | ingress | 8 | keyless flower, `Sample` (group `SFLOW_GROUP`) then `Gact(Unspec)`: samples every packet before storm, flowspec and the ACL, then falls through |
| `nos-acld` (#541) | ingress/egress | 100 | keyless flower `goto chain` 1000/1001; a PBR rule adds `skbedit mark` (byte 2, `0x00FF0000`, #1790); a flowspec redirect adds it too (slots 192..255, #1984) |

- One protocol per priority: a delete names the protocol the filters were added with (the kernel answers `EINVAL`, which a caller that tolerates a missing priority hides).
- Nobody deletes the `clsact` qdisc: every owner only ensures it.
- Delete only your own priorities (or chains).

## Files

- `consts.rs`: uapi values, grouped by header; private (N2 of #545).
- `encode.rs` (pure): types, `encode`, `dump_request`. Tests in `encode_tests.rs`, including the golden bytes of the former fdb/interfaced encoders.
- `decode.rs` (pure): `ack`, `dump_part`. Tests in `decode_tests.rs`, including a captured kernel dump reply.
- `genl.rs` (pure): family request/reply, psample sample decode. Tests in `genl_tests.rs`, from a captured kernel reply and sample.
- `socket.rs`: the only I/O, a fresh socket per call (plus the long-lived `SampleSocket`).

## Adding a key or an action

1. The constant in `consts.rs`, under its header's group, value from the header (not memory).
2. A field on `FlowerKeys` (or an `ActionKind` variant), encoded in `flower`/`action`; validate in `check` if the kernel can refuse it.
3. A byte test in `encode_tests.rs`, and a case in `tests/kernel.rs` read back with `tc filter show`.

## Kernel test

- `unshare -Urn cargo test -p nos-tc --test kernel -- --ignored` (needs `ip`, `tc`).
- With `NOS_TC_CAPTURE=1 ... --nocapture` it prints `DUMP_REPLY`, `FAMILY_REPLY` and `SAMPLE_MSG` hex, the sources of `decode_tests.rs`'s and `genl_tests.rs`'s fixtures.
