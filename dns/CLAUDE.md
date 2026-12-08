# nos-dns — stub DNS resolver (#1773)

A leaf crate with **no NOS dependencies** (tokio, socket2, getrandom). Hand-encoded: no `getaddrinfo` (it cannot bind to a VRF), no `/etc/resolv.conf`, no subprocess (#228).

- `codec.rs`: pure. `query` (EDNS0 OPT, 1232 bytes) and `parse` (checks ID, QR, the question; maps NXDOMAIN/SERVFAIL/REFUSED; follows a CNAME chain of at most 8; pointer loops and bad labels are `Malformed`). Never panics (test, fuzz target `dns_codec`).
- `lib.rs`: `Resolver::new(Vec<Server { addr, vrf, port }>, search)`, `resolve(name, Family)`. A literal IP returns at once. Servers are tried in order, 2 attempts of 2 s each (constants). UDP socket is `connect`ed (only the queried server's replies arrive) with a kernel-random source port; `TC=1` retries over TCP (RFC 7766). `vrf` is `SO_BINDTODEVICE`. `Family::Any` asks A and AAAA in parallel, AAAA first in the result.
- Search list: ndots=1 (fixed). A name with no dot tries each suffix first; a name with a dot tries itself first; a trailing dot is absolute.
- Cache per `Resolver`: TTL clamped to 5..=300 s, at most 256 entries. Callers keep one `Resolver` per config generation.
- Not built: DNSSEC, DoT/DoH, RFC 6724 sorting, negative caching.
- The socket code is in the coverage exclusion; the codec, search and cache logic are unit-tested, and `lib.rs` tests run a local in-process server.

Users: `nos-ztpd` (option 6 servers), `Host` consumers through `nos_daemon` (planned in the same PR series).
