# Open BGP work

Done features: `docs/protocols/bgp.md`. This list holds only what has no implementation (checked against `bgp/src` and `proto/src`).

## Capabilities and peers

- Dynamic capability negotiation. ORF other than the IPv4/IPv6 unicast address prefix type (the Cisco pre-standard type 128 is not decoded).
- `dual-as` (`docs/protocols/bgp.md`).
- Default TTL 1 for a direct eBGP session (`docs/protocols/bgp.md`).
- Optimal route reflection (RFC 9107, not built, #2063): ADD-PATH send already lets each client choose its own exit, and ORR needs the IGP cost seen from another router's position, i.e. a new query in `nos-ospfd`, `nos-ospfv3d` and `nos-isisd`, a test with four routers and an IGP, and no oracle (FRR 10.7.1 has none). Reopen when a real network has route-reflector clients without ADD-PATH.

## Address families

- Multicast SAFI (SAFI 2).
- VPN: inter-AS options B and C, carrier's carrier, a per-CE Site of Origin (one per VRF today), next-hop-self for reflected VPN routes (needs a local label).
- Multiple Labels capability (RFC 8277, code 8): `bgp/src/vpn/nlri.rs` sends `labels[0]` only.
- Labeled unicast: soft reconfiguration inbound and ADD-PATH for SAFI 4.
- Dynamic peers: BFD and RFC 8326 graceful-shutdown knobs (`session.rs`, `reconcile::gs_knobs`).
- EVPN: ADD-PATH (two PEs sharing an RD hide each other), reflection of unknown route types other than 9 and 11, an eBGP spine without `evpn-export-policy`.

## BMP

- Loc-RIB: the `F` (filtered) flag, multiple Loc-RIB instances and path ids (only the best path of the instance's table is sent).
- Statistics 16/17 for non-unicast families.
- Adj-RIB-Out pre-policy for EVPN, Flowspec and VPN.
- Out/In frame counters in `show bgp bmp`.
