# Segment routing (OSPF and IS-IS): the MPLS dataplane

Contributor-facing design for #1164 (RFC 8665), decided in #1165. The OSPF side (TE/Extended LSAs, SR TLVs, SPF to labels) is #1166-#1169; this page fixes what they program and who owns it. Built here: the wire types, `nos-ribd`'s ILM handling and the Linux driver.

## RFC 7684 framework (#1167)

Extended Prefix (opaque type 7) and Extended Link (8) LSAs are built: codec, per-entry origination (`LinkManager.extended_prefixes`, one LSA per entry), flooding, withdrawal and the receive log. #1168 fills `ExtendedPrefix.sub_tlvs` with the Prefix-SID sub-TLV (and the RI LSA with the SRGB), replacing the test-only `extended-prefix-lsa` knob; the Adj-SID codec is there too; #1169 does the same for Extended Link (Adj-SID). Details: [OSPF internals](../internals/ospf.md).

## What already exists (do not redo)

- Per-next-hop label stacks: `nos_proto::NextHop.labels`, `RibEntry.next_hops`, installed as `RTA_ENCAP` MPLS (ingress push), one `RTA_MULTIPATH` hop each (#594, #581). See [linux-drivers.md](linux-drivers.md#mpls-l3vpn-nos-ribd-581).
- The `net.mpls` sysctls (`driver/mpls.rs`, `Sysctl`) and the pop route of a VRF label (`RibDriver::sync_mpls`).
- Opaque LSAs and the RFC 7770 Router Information LSA in `nos-ospfd`.

## Decisions

- **Label space: a static SRGB, configured.** The operator gives each router an SRGB (base, size); nothing allocates it. A Prefix-SID is an index into it, so the label a neighbour pushes for us is `its_srgb_base + index` and must agree network-wide (RFC 8402). Allocating it dynamically would make the advertised SRGB depend on `nos-ribd` state and break the all-routers-agree property.
- **No clash with other label users.** The VPN label allocator (`table_registry::ensure_label`) starts at 1000 and is per-table. The SRGB default (16000-23999, the IANA/vendor convention) sits clear of it. `nos-ribd` refuses two sources claiming one label (`first wins`, logged `mpls label claimed by more than one source`); the commit refuses an SRGB that covers a configured `vpn.label` (#1168).
- **PHP by default.** The penultimate hop pops: its ILM entry for the egress router's Prefix-SID has an empty out-stack. Explicit null (labels 0/2) is accepted in an out-stack but is a per-SID flag (the NP/E bits of RFC 8665), set by #1168/#1169, never a global setting.
- **Reserved labels are refused**: incoming labels must be 16..=1048574; outgoing ones may also be 0 or 2. Label 3 (implicit null) is never put on the wire: PHP is an empty stack. (`driver::mpls::check_ilm`, defence in depth behind config validation.)

## ILM entries

An `IlmRoute { label, hops: Vec<NextHop> }` says what a packet arriving with `label` becomes:

| Case | `hops` | Kernel (`AF_MPLS`) |
|---|---|---|
| Transit swap | gateway, out-stack | `<label> as <out> via inet <gw> dev <if>` |
| PHP (penultimate hop) | gateway, empty stack | `<label> via inet <gw> dev <if>` |
| ECMP | several | `RTA_MULTIPATH`, each hop with its own `RTA_NEWDST` |
| Egress (our own Prefix-SID) | none | `<label> dev <vrf>`: pop, then an IP lookup in the table |
| Adj-SID (#1169) | the adjacency's gateway, empty stack (pop) | like PHP, pinned to that link |

- `interface_id` is the egress ifindex when the pusher knows it; otherwise `nos-ribd` resolves it with a route lookup of the gateway inside the table's VRF (`egress_in`). A hop that does not resolve is skipped (warned); an entry with no resolvable hop waits for the next re-apply.
- Ingress push (a prefix reached through a Prefix-SID) is not an ILM entry: `OspfRoute.next_hop_labels[i]` is the stack pushed toward `next_hops[i]`, which `ospf_entry` copies into `NextHop.labels` and the existing labelled-route install does the rest. A missing or empty stack is a plain IP hop.

## Who owns what

- **`nos-ribd`** owns every `AF_MPLS` route of its table: `RibRequest::PushMplsRoutes { instance, routes }` carries one OSPF instance's whole ILM set (replace, like a `Full`; empty removes), accepted from `ospfd`/`ospfv3d`/`isisd` only with `instance` equal to the identity name (`allowed`, no wildcard arm). The owner's family comes from the pushing role, so an OSPF and an IS-IS instance of the same name are two owners; across IGPs the first claim of a label wins (give each IGP its own SRGB range). `nos-bgpd` does not use this request: `PushBgpMpls` below. The `Rib` keeps one set per owner (`IgpOwner`), merged by label, and the driver converges the kernel to the merge (`RibDriver::sync_ilm`). An owner leaving the config at resync takes its set with it; a closed connection does not (same rule as OSPF routes, #1277).
- **BGP labels (#2072).** `RibRequest::PushBgpMpls { instance, prefixes, next_hops, guards, partial }` (role `bgpd`) replaces the whole set of the instance: the entries of labeled-unicast prefixes, those of VPN next hops (`vpn-next-hop-self`), and per eBGP peer the labels given to it. `nos-ribd` resolves each entry over the table (transport labels above the received stack; a VPN next hop may use a labeled BGP route once) and answers with the labels and the peers that failed. `nos-bgpd` advertises a label only after that answer. While the startup hold waits for another producer and an entry is missing, the answer is `Error` ("no verdict"): nothing is advertised or withdrawn, and the client asks again.
- **Partial sets (#2072).** After a restart `nos-bgpd` pushes at once with `partial`: `nos-ribd` adds and updates, and removes no entry, no guarded label and no guard, also not one that a predecessor of `nos-ribd` left in the kernel; it releases no label, and its startup hold still waits. The first push without `partial` (End-of-RIB of the labeled peers, at most 120 s) replaces the set. Labels are persisted per key, and only a full push releases them, so a partial one never gives a label in use to something else.
- **Label guard (#2072).** For each peer that is on a connected prefix (or named by ifindex), `RibDriver::sync_guards` keeps tc filters on the ingress of that link: priority 98 permits each label given to the peers of the link, 99 drops all other MPLS. The link of a peer is the one whose interface address covers it (a FIB entry of protocol `kernel`), never the way of another route. They stay over a restart of `nos-ribd` and over a link that goes down, also both together and when a default route then covers the peer, and go with the peer or an orderly stop; after that the link accepts any label again if its `mpls input` stays on.
- **Ownership in the kernel.** `AF_MPLS` is per network namespace, shared by every `nos-ribd`. Our routes carry `rtm_protocol = RTPROT_OSPF` and leave over this table's VRF or an interface enslaved to it; `sync_ilm` removes only such routes, so a crashed predecessor's leftovers are found and removed while another table's routes and the L3VPN pop route (default protocol) are never touched.
- **Cleanup.** Every `sync_ilm` removes the entries no longer wanted; `teardown` (SIGINT) calls it with an empty set and the hold off (`converge_ilm`). Removal of an unresolved or vanished interface is the kernel's (its routes go with the device).
- **Startup hold (#1897).** ILM entries use the routes' hold: `has_nos_routes` also finds an ILM entry over the VRF (a dump error counts as found), and while `keep_stale` is on `sync_ilm` removes only an unwanted entry this process installed (`mpls::ilm_removals`; the rest is logged `keeping stale mpls ilm routes table=<t> held=<n>`, debug). The release (each producer's `Full`, or 120 s) removes the rest. With no producer configured the hold ends at the first resync.
- **Push order (#1897).** On a new connection `nos-ospfd` sends its ILM set before its route `Full` (`rib_push_client::push_snapshot`; an empty set is not sent): `nos-ribd` reads one connection in order, so the set is in the `Rib` before that `Full` can end the hold. A failed ILM write sends no `Full`.
- **Record (#1897).** A failed kernel delete or replace keeps its entry in the driver's ILM record, so the next pass retries; the loop goes on after a failure and returns the first error.
- **VPN pop routes (#1897).** `sync_mpls` skips `ILM_PROTOCOL` routes (`mpls::vpn_pop_of`), so a local-SID pop (`dev <vrf>`) is never taken for a stale VPN label.
- Known limits (#1897):
  - The kernel entry does not record its owner, so every predecessor entry stays until all configured producers pushed, or the hold ends.
  - If `nos-ospfd` also restarts and its first `Full` is partial, the release removes the entries it has not pushed yet; routes behave the same.
  - An entry this process adopted (replaced) and then loses its owner's claim is removed at once.
  - A wanted entry with no resolved next hop is removed when no hold keeps it; after the hold this also applies to a predecessor entry its owner pushed again.
- **Per-interface `mpls input`.** Labelled packets are dropped unless `net.mpls.conf.<if>.input` is 1. The label guard drops segment-routing labels as well: no segment-routing IGP on a link to an eBGP peer that gets labels. The owner is `nos-interfaced` (#1380): `Interface.mpls_input` (`set interface <name> mpls input`, `nos-provision --mpls-input-interface`) drives `InterfaceDriver::set_mpls_input` on every resync. The Linux driver reads the sysctl and writes 1 only when it differs; unset, it writes 0 only if this process switched it on (a value the operator wrote on an unconfigured interface is left alone, and a restart forgets what it set). `nos-ribd` no longer touches it, so every core-facing link of an SR or L3VPN router needs the knob. Log: `set mpls input interface=<if> enabled=<bool>`; a missing `net.mpls.conf` entry (`mpls_router` not loaded, no such device) warns on every resync while the knob is set.
- **Platform labels.** `net.mpls.platform_labels` is grown above the largest ILM label (never shrunk), as for VPN labels. The e2e harness also sets it, from a privileged helper (`mpls_ready`). Docker's defaults deny a container's write; the `security_opt` entries of `docker-compose.yml` allow it ([linux-drivers.md](linux-drivers.md#mpls-l3vpn-nos-ribd-581)).

## Failure behaviour

- An ILM `Err` (a label the kernel refuses, a read-only `platform_labels`) marks the kernel gate dirty: the whole table, ILM included, is re-applied at once and then every 10 s, so a later fix is picked up.
- A route install that fails leaves its shadow entry unset, so the next pass retries it; the others still go in.
- Steady state writes nothing: an entry is re-sent only when absent from the kernel dump or different from its shadow.

## Logs

- `installed mpls ilm route table=<t> label=<l> out=<stacks per hop> gateway=<gws>` after the kernel accepted it (an egress entry shows `out=[]`).
- `removed mpls ilm route table=<t> label=<l>`.
- `mpls label claimed by more than one source`, `mpls ilm next hop skipped: unresolved`, `failed to apply mpls ilm routes`.

## Verification

- Unit: wire round trip and variant index (`proto/src/rib.rs`), message building and checks (`driver/mpls.rs`), merge/replace/classification (`server.rs` tests, noop driver).
- e2e `mpls-ilm` (drivers group, [e2e-phases.md](../e2e-phases.md)): a hidden `nos-ribd --test-ilm` stands in for the OSPF daemon and programs one swap, one PHP and one egress entry into the real kernel; the phase asserts the install lines, steady-state quiet, and removal on SIGINT; then (#1897) a predecessor's entry (`ILM_STALE`) survives a `nos-ribd` crash restart while `nos-bgpd` is frozen and goes at the release. `ospf-sr` (#1897) restarts router-b's `nos-ribd` with its `nos-ospfd` frozen: no ILM entry is removed and the labelled ping still crosses. Forwarding a labelled packet across routers is the epic's own acceptance (#1169).

## SPF to labels and the ILM push (#1381)

- `nos-ospfd` derives labels in `spf::attach_labels` and the ILM in `spf::ilm_routes`; `rib_push_client` sends both (`next_hop_labels` on `PushOspfRoutes`, the full ILM set on `PushMplsRoutes` whenever it changes, empty to withdraw). Rules and ceilings: [OSPF internals](../internals/ospf.md).
- ILM per Prefix-SID: incoming label = our SRGB base + index; hops = the route's next hops with the stack each is sent with (empty = PHP pop); our own SIDs are egress entries.
- Adj-SIDs (#1382): with an SRGB set, each `Full` adjacency (p2p, p2mp, and each `Full` neighbour on a DR-adjacent broadcast link as a LAN Adj-SID) gets a dynamic label from 24000 up (`link/adj_sid.rs`: stable per local address and neighbour, never freed, clear of the default SRGB and the VPN labels). It goes into one Extended Link LSA per Router-LSA link (sub-TLV 2, or 3 with the neighbour) and into the ILM as a pop toward the neighbour's address (empty stack, like PHP); both disappear with the adjacency.
- `show ospf segment-routing` (`OspfRequest::GetSegmentRouting`, `LinkManager::sr_summary`, `GET /v1/ospf/segment-routing`): SRGB ranges, Prefix-SIDs (index and label) and Adj-SIDs read from every area's LSDB, ours included. Classified like `GetDatabase` (`User`, `Restd`).
- A labelled route whose hop carries no ifindex (an OSPF Prefix-SID route) resolves its egress with a lookup of the gateway in the table's own VRF when the table has no L3VPN underlay (`egress_of`, found by the `ospf-sr` phase, #1383); before, it was skipped as `next hop unresolved`.
- Forwarding is e2e-proven by `ospf-sr` (#1383): labelled packets and an Adj-SID packet crossing a transit router, read from the kernel MPLS counters.

## IS-IS (#1968)

- `nos-isisd` (RFC 8667) is the third ILM owner and follows the same rules: labels per next hop on `PushIsisRoutes` (`IsisRoute.next_hop_labels`), the whole ILM set on `PushMplsRoutes` before the route `Full` and on every change, empty to withdraw (segment routing off). Its own SIDs are egress entries, Adj-SIDs pops toward the neighbour (dynamic from 24000, one per circuit, neighbour and address family).
- Remote LFA over SR: `IsisRoute.backup_next_hop_labels` is the PQ node's label in the first hop's SRGB; `nos-ribd` installs the backup slot with an MPLS push at the backup metric (`installed labelled route ... backup=true`) and builds no `rlfa` device.
- `GET /v1/isis/segment-routing` (`IsisRequest::GetSegmentRouting`): SRGBs, Prefix-SIDs (flags, index, label), Adj-SIDs. Operator view: [IS-IS](../protocols/isis.md#segment-routing).
- e2e: `isis-sr-frr` (against FRR) and `isis-remote-lfa-sr` (five NOS routers).
- OSPF TI-LFA (#1811) reuses this labelled-backup path: `OspfRoute.backup_next_hop_labels` is the whole repair stack (Node-SID, Adj-SID, ...), `ospf_entry` sets `RibEntry.backup_labels` when there is a next-hop backup. Flexible-algorithm labels (#1823) are ILM entries only, from `ilm_routes`; no IP route carries them. e2e: `ospf-ti-lfa`, `ospf-flex-algo`.
- IS-IS TI-LFA and flexible algorithms (#2060) use the same two paths: `IsisRoute.backup_next_hop_labels` with a stack of up to 6, for IPv4 and IPv6, and ILM entries from `sr::ilm`. e2e: `isis-ti-lfa`, `isis-flex-algo-frr`.

## OSPFv3 (#1815)

- `nos-ospfv3d` (RFC 8666) is the fourth ILM owner (`Role::Ospfv3d`, owner family `Ospfv3`) and follows the OSPFv2 rules: labels per next hop on `PushOspfRoutes` (`OspfRoute.next_hop_labels`), the whole ILM on `PushMplsRoutes` before the route `Full` and on every change, empty to withdraw. Its next hops are link-local, so each label hop and ILM hop carries the ifindex; the explicit null is label 2. Unlike OSPFv2, inter-area routes (the ABR's copied SID, NP set, E clear) and external routes (the ASBR's SID) are labelled too.
- The SR codec and the stack rule live in `nos-ospf-common::sr` (the flexible-algorithm rules in `nos-spf`), used by both OSPF daemons (`OSPFv2` and `OSPFv3` differ in sub-TLV types and fixed-octet order only). Flexible algorithms (RFC 9350) on v3 are ILM entries only, from `LinkManager::ilm_routes`.
- `GET /v1/ospfv3/segment-routing` (`Ospfv3Request::GetSegmentRouting`, `Ospfv3SrSummary` with IPv6 prefixes). Operator view: [OSPFv3](../protocols/ospfv3.md#run-segment-routing-rfc-8666). e2e: `ospfv3-sr`.

## TI-LFA and flexible algorithms (#2060)

The rules are in `nos-spf`, once for the three IGPs; a daemon supplies a graph and label closures.

- `spf/src/flex.rs`: FAD election (`select_fad`: any originator reachable in algorithm 0, whatever it takes part in), what is supported, and `link_metric`, the one place that prunes a link, called for the path direction only. A router announces an algorithm only while `select_fad` returns a definition.
- `spf/src/ti_lfa.rs`: `Planner` gives the repair of a destination: node, then link and local SRLG, then link; for a LAN the whole LAN, then our interface. `Labels.node` and `Labels.adj` turn segments into labels. One reverse Dijkstra per target and destination vertex, cached. One `Budget` per SPF run (all levels, topologies, areas) bounds the search on a large LSDB; an answer found on a used up budget is refused, because a path over the failed link may have gone unseen.
- Each daemon builds the graph of both features in one place: `spf::Topology` in `nos-ospfd` and `nos-ospfv3d`, `spf::build` in `nos-isisd`. LAN neighbours are direct root edges.

## SR policies (#2059)

- Owner: the `nos-ribd` of the table. It has the routes, the ILM set of each IGP, the nexthop groups and the kernel gate; there is no new process or socket. `rib/src/sr_policy.rs` is pure: configuration, ILM set and a route lookup in, `Steering` and `SrPolicies` out.
- A segment is resolved from the ILM set. `IlmRoute.sid` (`IlmSid`: prefix, algorithm, index, SRGB of the owner) links a label to its prefix. The stack at ingress is the ILM hop's stack, then the other segments, then the service label (RFC 9256 section 8.3). A later segment is the SRGB base of the router that pops the one before it, plus the index.
- The labels of a flexible algorithm are in the same set, so an `algorithm` path and `on-demand` need nothing more from an IGP.
- `nos-bgpd` sends the colours of each path (`BgpRoute.next_hop_colors`, `NextHopQuery.colors`) and decides nothing. It leaves out the colours that a peer may not use (`color-steering`).
- Kernel: a coloured or recursive route has the group key of #2071 with the colours added (gateways and colours), so one change of a policy is one group replace. Details: [RIB internals](../internals/rib.md#sr-policies-and-colour-steering-2059).
- Binding SID: one more ILM owner, installed last; a label that another owner has stays with that owner (log `binding sid is another source's label, not installed`, evt `sr-binding-sid-conflict`). `AF_MPLS` takes no weights and no nexthop id, so each hop is repeated by its reduced weight, at most 32 hops.
- SRv6: `sr_policy::pack` builds the carriers. A segment list travels in `NextHop.labels` in the coded form of `nos_proto::srv6_labels`.
- The candidate paths are compared by RFC 9256 section 2.9 with their Protocol-Origin, so a BGP source (SAFI 73, #2061) needs no change here.
- e2e: `sr-policy`, `srv6-usid`.

## Not here

SR-MS (mapping server), transit (ILM) protection (a segment of an SR policy is not protected in the middle of the path), TI-LFA for a flexible algorithm, SRLG exclusion in a flexible algorithm. TI-LFA (ingress, algorithm 0) and flexible algorithms (RFC 9350, ILM only) are built for OSPFv2, OSPFv3 and IS-IS. SRGB/Prefix-SID/Adj-SID configuration, the SPF-to-label mapping and `show ospf segment-routing` are built (above); the kernel ILM has no `show` of its own, its log lines and `ip -f mpls route` are what you read.
