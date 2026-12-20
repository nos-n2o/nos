# nos-macsec — MACsec key agreement (`nos-macsecd`)

MKA (IEEE 802.1X-2010) between NOS systems, one fixed process, `CAP_NET_RAW` only. It never touches the kernel's MACsec state: `nos-interfaced` owns the `macsec` device and its SAs (`driver/macsec.rs`), fed by `InterfaceRequest::PushMacsec`. Operator page: `docs/protocols/macsec.md`; internals: `docs/internals/macsec.md`.

## Rules

- `kdf.rs`, `mkpdu.rs` and `kay.rs` are pure (time, random and frames are arguments). `link.rs` is the only I/O: the EAPOL socket (`nos-l2-socket`, EtherType 0x888E to 01:80:C2:00:00:03) and the pushes.
- Keys never reach a log or a status: `MacsecSa`'s `Debug` hides the key, `Keys` is zeroized on drop, the CAK is an admin-keystore label (`MacsecProfile.cak_ref`) that only `Role::Macsecd` sees.
- `mkpdu::decode` never panics (`get`, length checks, a fuzz-style test). A frame is accepted only with the right CKN and ICV; anything else is counted in `rx_dropped`.
- Push before you speak: `link::session` awaits `Applied` for the new association set before the next MKPDU, so a peer never hears that we receive with a key the kernel does not hold yet.
- Hitless order is in `Kay`: a new key is installed for receive at once, transmit moves when every live peer reports receiving it, the old key goes when every live peer transmits with the new one. A change here needs the `a_rekey_is_hitless_*` test and the `macsec` phase.
- A key server needs a live peer; `macsec-key-server false` on both ends never agrees (documented). `validate strict` plus no TX SA means no clear text without keys.
- The 2010 text has no XPN: the salt and SSCI are NOS's (`kdf::xpn_salt`, SCI order). NOS to NOS only; no interop claim.
- The `--rekey-file` flag exists only in `dev-args` builds (e2e on-demand rekey).
- Config is polled every 5 s (`daemon::TICK`, listed in `DAEMON_TICKS`); a changed `LinkSpec` restarts the link task.
