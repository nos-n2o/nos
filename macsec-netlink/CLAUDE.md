# nos-macsec-netlink — hand-encoded MACsec generic netlink

A leaf crate (only `netlink-sys`, no NOS dependencies, like `nos-tc`): the kernel's `macsec` generic-netlink family (`linux/if_macsec.h`) that programs secure channels and associations (SC/SA) of a `macsec` link, plus the dump that reads them back with counters. The link itself (`IFLA_INFO_KIND macsec`) is `nos-interfaced`'s rtnetlink code. #228 forbids `ip macsec`.

- `Macsec::open()` resolves the family (`CTRL_CMD_GETFAMILY`; `ENOENT` while the `macsec` module is not loaded) and every call opens its own socket. All calls block: use `spawn_blocking`.
- Commands: `add_rx_sc`/`del_rx_sc`, `add_tx_sa`/`upd_tx_sa`/`del_tx_sa`, `add_rx_sa`/`upd_rx_sa`/`del_rx_sa`, `dump() -> Vec<Secy>` (per device: SCI, encoding SA, tx SAs, rx SCs and their SAs with `next_pn`, `active`, packet counter).
- The kernel creates an SA inactive: every add sends `ACTIVE` explicitly. The PN is a `u64` attribute for an XPN link (with `SSCI` and `SALT`), else `u32`. A SCI is 8 bytes exactly as on the wire (MAC, then the port big endian).
- Encoders are pure (`encode.rs`, byte-vector tests); `socket.rs` is the only I/O and is excluded from coverage like the other raw-socket FFI.
- The encoding SA of the link is not a genl attribute: it is `IFLA_MACSEC_ENCODING_SA` on the rtnetlink link (`nos-interfaced`).
