# nos-fdb — Forwarding-database (EVPN/VXLAN) component

`nos-fdbd` is the MAC counterpart of `nos-ribd`: one process per `BroadcastDomain` that has a `vni` (spawned by `nos-watchdogd` through `instances::manage`, `claim_label: "vni"`, like `nos-restd`'s `rest-api`). It owns the kernel side of the domain's EVPN: a VXLAN device enslaved into the domain's bridge, and the bridge FDB behind it, in both directions.

Like `nos-ribd` (per `RoutingTable`), it deletes what it owns on shutdown; `nos-bgpd` pushes received EVPN routes in (`FdbRequest::PushEvpnRoutes`), it pushes local MACs out (`BgpRequest::RedistributeMacs`).

Config is a `BroadcastDomain` (`vni`, `rd`, route targets, `vtep_source`, `redistribute from mac|arp|connected to bgp <instance>`, `neigh_suppress`). The daemon is only *ready* (`fdb::Ready`) when `rd`, `vtep_source`, `mac_redistribute`, the bridge (`nos-interfaced` `GetBroadcastDomain`) and the VTEP address (`GetInterface`) all resolve; until then it idles and the 10s tick retries. A `neigh_suppress` or `irb`-only change is applied in place, never a rebuild.

## Kernel pitfalls (`driver/`)

`FdbDriver` (`--driver linux|noop`). Each of these cost a debugging session:
- `vx<vni>` needs **`dev <underlay>`** (`eth0`, or `lo<table-id>` via `RibRequest::GetTableId`): inside a VRF the kernel binds the UDP socket only through that device. A device opened before its underlay joined the VRF is reopened (`bound_master`), else every FDB nexthop group is sent via the main table and dropped (`tx_carrier_errors`).
- Every remote FDB entry must name its underlay (`via`/`NDA_IFINDEX`, the `underlay` map).
- Flood list = one all-zero-MAC entry per remote VTEP, which needs `NLM_F_APPEND`; `NeighbourAddRequest` hardcodes its flags, so every FDB write is a raw `Handle::request`.
- Remote MAC: `NTF_SELF|NTF_MASTER|NTF_EXT_LEARNED`, permanent. Bridge-port learning is **off** on `vx<vni>` (`IFLA_BRPORT_LEARNING`, #173).
- Segment pin: `NUD_NOARP` + nested (`NLA_F_NESTED`) `NDA_FDB_EXT_ATTRS { NFEA_ACTIVITY_NOTIFY }`, not `extern_learn`.
- Single-active block: STP state **disabled** via `RTM_SETLINK` + `IFLA_PROTINFO`. *Blocking* and the `RTM_NEWLINK` slave-data path silently do nothing.
- A forward-facing FDB entry must be **deleted before it changes form** (nexthop group vs plain): the kernel keeps the old form on `replace`.
- Nexthops are hand-encoded netlink (`nos-nexthop`, tests pin the bytes); tc goes through `nos-tc` (`tc/CLAUDE.md`: VXLAN ingress 1-4, segment-port egress 1-2 are ours).
- With the underlay in a VRF, receiving VXLAN needs `net.ipv4.udp_l3mdev_accept=1`; the e2e helper sets it, nos cannot.
- `local_mac_ages` (`NDA_CACHEINFO` `used`, USER_HZ ticks) is read per `GetMacs`, never stored: `refresh_local` must not see a ticking age (#1463).
- Loop guards: `local_macs` skips `extern_learn` entries, the VXLAN port, inactive segment pins.

## IPC

- `--listen-socket` `/run/nos/fdb-<domain>.sock`; `allowed`: `PushEvpnRoutes` is `bgpd`'s, `GetMacs` is `user`/`restd`. `server::handle_connection` stages `EvpnUpdate::FullPart`s per connection and applies the assembled `Full` once (#720). The other direction, `bgp_client.rs`'s `RedistributeMacs`, cuts a big `Full` the same way (`send`, `EvpnUpdate::split_with`, #725).
- `bgp_client.rs` originates this domain's Type-3, Type-2 (MAC and MAC+IP) into `ServiceRef::BgpInstance(mac_redistribute)`, `Full` on every (re)connect.
- **Route-Target filtering is fdbd's** (`fdb::desired`): `nos-bgpd` pushes every received EVPN route. A Type-3 floods to `flood_vtep` (its IR PMSI endpoint), never its Originating Router IP; no `flood_vtep` (no PMSI, non-IR, VNI 0) = ignored (#626).
- Symmetric IRB (#188): `Ready.irb` from `RibRequest::GetEvpnIrb`.
- Type-5, the L3 VNI and the Router's MAC are `nos-ribd`'s (`docs/internals/rib.md` "EVPN IP-VRF"); MAC mobility is resolved in `nos-bgpd`.

## Ethernet Segments, DF and local bias: invariants

- `df.rs` is pure. `Fdb::sync_df` re-runs the election on every received Type-4/per-EVI A-D change and every resync; an algorithm change re-elects without a new DF wait.
- DF wait blocks the port first; the election is applied only when it ends.
- `desired` pins a remote Type-2 for a local segment only while the port can carry unicast (`pinnable`).
- ESI = `esi`, or for `esi-auto` `derived_esi` (`interface_client::port_aggregate`, #1546); none = plain port, logged once per transition.
- ES-down comes from `port_up` (`IFF_LOWER_UP`), read by `refresh_local`; a dead port withdraws Type-4 and both Type-1.
- Mass withdrawal: a remote Type-2 with a non-zero ESI is installed only while its PE's per-ES A-D is held.
- Local bias (RFC 8365 §8.3.1, #24) **replaces** "non-DF refuses all BUM". BUM reaching an all-active segment port P: from a local access port, deliver always; from the VXLAN port, from a PE on P's segment, drop always; from any other PE, deliver only when P is the DF. Unknown unicast keeps the DF rule; single-active is excluded.
- **Order is the safety property** (`sync_df`): egress filters, then ingress marking, then the multicast/broadcast flood flags open. A missing piece degrades to duplicates, never loss. If tc setup fails the port keeps DF-only flooding (`local_bias: false`, warning `local bias unavailable, df-only flooding`).
- The mark is `0xE5000000|bitmap(P)` (mask `0xFF00FFFF`); 16 all-active segments per domain, the 17th is DF-only.
- `enc_src_ip` needs tunnel metadata on: `set_local_bias` keeps a `nop` `tun_id` fib rule per domain (#460).
- A Type-4 counts only when it carries its ESI's ES-Import RT (`es_import_ok`; else ignored, warned once per change): `ad_index` (any ESI) feeds only the single-active `backup_pe`; `plan_df` reads Type-4s itself, by exact ESI. `max_remote_macs` (`sync_keys`) admits the lowest N remote `Mac`/`MacGroup` addresses incrementally (#604; every change to a route's `desired` inputs must pass that key to `sync_keys`; `holders` refcounts `installed`); neighbours, flood, `SegmentMac` don't count.
- Q-in-VNI (#1569): a remote Mac/MacIp/Imet needs RT, VNI and a linked tag (`Ready.inner_vlans`); `Installed::Mac{vlan}` + refcounted `VxlanMac`.
- IGMP/MLD proxy (#1579): Type 6 in `local_routes`/`desired`; I/M by one gate, `proxy_flags` (not with Q-in-VNI + segments). `sync_mcast` keeps the order: flooding opens first, `Installed::Group` (VXLAN MDB) and the ordinary router port close last. Never turn `mcast_flood` off on `vx<vni>` (breaks ND). Details: evpn-vxlan.md "IGMP/MLD proxy".
- While selective (#1753): `vx<vni>` drops IGMP and MLD queries in and out (`apply_query_drop`, tc prio 1/2, before the ingress marks; out too, a starting PE queries its peers within ms): a query heard over the VXLAN makes the bridge ignore leaves. Each `Group` comes with `VxlanPortGroup`, the bridge's own entry for the vx port (`port_add`): the VXLAN MDB alone does not make the bridge forward.
- Types 7/8 (#1580): `refresh_sync` polls segment-port MDB timers (a leave raises no event); `sync_routes` originates, `synced_group` installs `Installed::PortGroup` (permanent MDB entry); never `max_remote_macs`. evpn-vxlan.md.
- Ceilings are `ponytail:` comments in `fdb/src` (HRW only nos-to-nos, 255 nexthops + groups per domain, 16 segments, reserved mark bits, `del_segment_mac`).

## Modules

| Module | Role |
|---|---|
| `main.rs` | flags, PKI identity from stdin, tracing + `ForwardingLayer`, spawns reconcile / local-MAC loop / bgp push / server; SIGINT deletes the VXLAN device |
| `fdb.rs` | `Fdb`: the MAC table (`received`, `installed`, `local`, `ads`, `es_down`); pure `desired`/`local_routes`/`plan_df`/`plan_local_bias`/`ad_index`; `set_ready`/`apply_push`/`sync_df`/`refresh_local` |
| `df.rs` | pure DF election (`candidates`/`elect` modulo, `elect_hrw`/`hrw_weight`, `effective`) |
| `reconcile.rs` | config diff + tick → `Ready` → `Fdb::set_ready` |
| `driver/` | `FdbDriver`, `linux.rs`, `noop.rs`, `is_local_mac` (pure) |
| `bgp_client.rs`, `interface_client.rs`, `server.rs` | push to `nos-bgpd`; bridge/VTEP/bond lookups ; `GetMacs`/`PushEvpnRoutes` |

`nos-e2e evpn-fdb`, `evpn-mcast`, `evpn-qinvni`, `evpn-esi`, `evpn-single-active`, `evpn-dataplane`, `evpn-v6` are the end-to-end proof.

Details: [implementation notes](../docs/protocols/evpn-vxlan.md#implementation-notes-nos-fdbd).
