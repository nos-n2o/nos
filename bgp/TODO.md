# Open BGP work

Done features: `docs/protocols/bgp.md`. This list holds only what has no implementation (checked against `bgp/src` and `proto/src`).

## Capabilities and peers

- ORF capability and dynamic capability negotiation.
- `dual-as` (`docs/protocols/bgp.md`).
- Default TTL 1 for a direct eBGP session (`docs/protocols/bgp.md`).
- RFC 7606 section 3(d): AFI/SAFI disable on a malformed MP attribute.

## Address families

- Multicast SAFI (SAFI 2).
- VPN: inter-AS options B and C, carrier's carrier, a per-CE Site of Origin (one per VRF today), next-hop-self for reflected VPN routes (needs a local label).
- Multiple Labels capability (RFC 8277, code 8): `bgp/src/vpn/nlri.rs` sends `labels[0]` only.
- Labeled unicast (#2063): graceful restart and route-refresh stale marking for SAFI 4; IPv6 labeled routes over an IPv4 next hop are not installed.
- Dynamic peers: BFD and RFC 8326 graceful-shutdown knobs (`session.rs`, `reconcile::gs_knobs`).
- EVPN: ADD-PATH (two PEs sharing an RD hide each other), reflection of unknown route types other than 9 and 11, an eBGP spine without `evpn-export-policy`.

## BMP

- Loc-RIB monitoring (RFC 9069, peer type 3; `bmp.rs` has peer types 0 and 1 only).
- Statistics 16/17 for non-unicast families.
- Adj-RIB-Out pre-policy for EVPN, Flowspec and VPN.
- Out/In frame counters in `show bgp bmp`.
