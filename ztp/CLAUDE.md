# nos-ztp — zero-touch provisioning (`nos-ztpd`, #1841)

One fixed process (`ServiceRef::Ztp`, `Role::Ztpd`, uid 10017, file caps `cap_net_admin,cap_net_raw,cap_net_bind_service`). While `nos-configd` says the router is at factory default it asks DHCP for a config file, fetches it and sends it to `nos-configd` with `Request::ZtpApply`. Operator page: [Zero-touch provisioning](../docs/protocols/system.md#zero-touch-provisioning).

## Modules

- `dhcp.rs`: ZTP's DHCPv4 reply fields on `nos-dhcp` (header, options), `Client` (DISCOVER, first usable OFFER, REQUEST, ACK), and `check` (the offer rules, `Refusal`). Private options: `OPT_SPKI_SHA256` 224, `OPT_FILE_SHA256` 225, 32 raw bytes each. Option 67 is the URL.
- DNS: `nos-dns` `Resolver` (A, servers from option 6), no own resolver.
- `http.rs`: `Url::parse`, and an HTTP/1.0 GET over any stream (no chunking, no redirect, 2 MiB body).
- `fetch.rs`: the SPKI-pinned rustls verifier, hash check, `parse_config`.
- `lease.rs`: rtnetlink (links, address, default route metric 4000). Real kernel only.
- `daemon.rs`: the actor and `Shared` status. `server.rs`: `show ztp` (`User`/`Restd`).

## Rules that bite

- **DHCP is not trusted.** A rogue DHCP server on the segment names its own URL, pin and hash. The pin and the hash prove only that the file is the one DHCP named. Accepted by the owner; keep the operator warning in `docs/protocols/system.md`.
- **https needs option 224, http needs option 225**, else the offer is refused before any connection (`dhcp::check`). No redirect is followed. The chain is never checked against a CA; the leaf's SPKI hash must equal the pin and the TLS 1.3 handshake signature is verified. TLS 1.2 is refused.
- **Clock.** `notBefore` is skipped only while the clock is before the binary's build time (`NOS_BUILD_UNIX`, `build.rs`). `notAfter` always applies.
- **Factory default is configd's flag** (`ConfigStore::factory_default`, set when the config has no user at start, cleared by every broadcast). `nos-ztpd` asks with `IsFactoryDefault`; `ZtpApply` is refused by `nos-configd` again when it is not. The file must define a user (else `admin`/`admin`).
- **The lease is temporary.** The address and the default route are removed after the fetch, success or not. Nothing here uses `std::process::Command` (#228).
- **One interface at a time**, in name order, `SO_BINDTODEVICE` UDP 68, broadcast flag set. A refusal on one link does not stop the next; the round's error is the most informative one. Back-off 30 s doubling to 15 min.
- **"Physical"** means no link kind, or `veth` (the lab). `ztp interface` limits the names.
- **The file is a complete `config.yaml`**: same loader, so every field a config always has must be present.
- `ponytail:` A only (no AAAA), no DHCPRELEASE, no option 52 overload, DHCPv4 only.

Details: `nos-e2e ztp` (needs `tools/ztp-stub`, the lab-only DHCP/DNS/HTTP/HTTPS server).
