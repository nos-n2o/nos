# MACsec internals

How `nos-macsecd` (`macsec/`) and the MACsec part of `nos-interfaced` work. The operator page is [MACsec](../protocols/macsec.md); rules are in `macsec/CLAUDE.md`.

## Split

- `nos-macsecd` holds only `CAP_NET_RAW`. It never touches the kernel's MACsec state. It pushes the wanted associations of a link to `nos-interfaced` with `InterfaceRequest::PushMacsec(MacsecState)` and waits for `Applied` before it sends the next MKPDU, so the receive side exists before a peer is told we receive.
- `nos-interfaced` creates the `macsec` device (alias `nos-macsec`, `driver/macsec.rs`, before any `apply` of the resync), keeps the last push per link, and re-applies it on every resync. The diff of kernel against wanted is `driver::macsec::plan` (pure, tested); the kernel is read and written through `nos-macsec-netlink` (generic netlink, hand-encoded) and the encoding SA through rtnetlink (`IFLA_MACSEC_ENCODING_SA`).
- Keys travel in `MacsecSa` (hidden in `Debug`) only over the mutual-TLS IPC. The CAK is an admin-keystore entry that `Config::for_role` shows only to `Role::Macsecd`.

## MKA (`macsec/src`)

- `kdf.rs`: the AES-CMAC KDF (counter, label, 0, context, length), KEK and ICK from the CAK and the first 16 octets of the CKN, the SAK, the ICV, RFC 3394 key wrap. Vectors come from python `cryptography` (an independent implementation of hostap's `ieee802_1x_key.c`), RFC 3394 and RFC 4493.
- `mkpdu.rs`: the Basic, Live and Potential Peer List, SAK Use and Distributed SAK parameter sets, the ICV over the whole frame from the Ethernet header to the ICV (EAPOL length final). Decoding is bounded and has a garbage test.
- `kay.rs`: `Kay` is pure (time, random and frames are arguments). A peer is live when its MKPDU lists our MI. The key server is the live peer, or us, with the lowest `(priority, SCI)` among those that may be key server. The key server generates a SAK when a live peer joins or leaves (at most once per life time), on request, or at the start. A distributed SAK is repeated until every live peer reports it in SAK Use. Transmit starts when every live peer reports receiving the key; the old key goes when every live peer reports transmitting with the new one.
- `link.rs`: one task per link (EAPOL socket from `nos-l2-socket`, `Kay`, pushes, status); it ends when the parent is recreated and the daemon restarts it. `daemon.rs` polls the config every 5 s.
- The SCI is the parent's MAC and port 1, which is the kernel default of the `macsec` device.

## Kernel facts

- The kernel adds an SA inactive: every add sends `ACTIVE`. Port 1 and the MAC of the parent make the SCI. The PN attribute is 64-bit only on an XPN link, with an `SSCI` and `SALT`.
- A TX SA is installed only for the key that transmits. The kernel link has no SA before the first SAK: with `validate strict` and no operational TX SA nothing leaves in clear text.
- Dev builds (`dev-args`): `nos-macsecd --rekey-file <path>` issues a new SAK when the file content changes (the e2e phase `macsec`).

## e2e

- Phase `macsec` (Drivers group, needs the host `macsec` module) runs on the `link_veths` pair. Waits are on the milestone events, joined by `sak_id`; the oracles are `GET /v1/macsec`, `GET /v1/capture` on `eth1` (only EtherTypes `0x88E5` and `0x888E`) and a ping loop that must lose nothing across a rekey. BGP over `macsec0` was in the plan; the phase proves the data path with ICMP instead.
