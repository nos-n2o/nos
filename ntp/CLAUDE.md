# nos-ntp — NTP and NTS client (`nos-ntpd`, #1769)

One fixed process (`ServiceRef::Ntp`, `Role::Ntpd`, uid 10019, file cap `cap_sys_time=ep` only). Reads `Config.ntp`, polls every server, disciplines the clock, serves `show ntp` (`User`/`Restd`). Operator page: `docs/protocols/system.md`.

## Modules

- `packet.rs`: RFC 5905 header, offset and delay, bogus-packet and Kiss-o'-Death checks, extension fields.
- `select.rs`: 8-sample filter (lowest delay) and Marzullo selection (`prefer` breaks ties). 1 or 2 servers: the best one, no cross-check.
- `discipline.rs`: the settled step policy. First sync steps any offset; later up to 125 ms slew, up to 1000 s step with a `warn`, above that refuse (`ntp panic`, clock unchanged). A step above 60 s makes `daemon.rs` send `WatchdogRequest::ClockStepped`.
- `nts.rs`: RFC 8915 extension fields, cookie jar (never reuse a cookie, 8 kept), AES-SIV-CMAC-256 from the `aes-siv` crate. `ke.rs`: NTS-KE records and the TLS 1.3 client.
- `clock.rs`: `Linux` (`clock_adjtime`, `clock_settime`) and `Noop`; excluded from coverage. `--clock noop` exists only in `dev-args` builds.
- `daemon.rs`: `Core` (decisions, unit-tested) and `run` (sockets). `server.rs`: IPC.

## Rules that bite

- **Lab clock.** There is no time namespace: a real step in a container moves the host clock. The lab runs `--clock noop`; the Linux FFI is proven only by the read-only `adjtimex(0)` probe at start. Say so in the PR.
- **TLS policy exception.** NTS-KE servers are third parties: classical TLS 1.3, ALPN `ntske/1`, `webpki-roots` or the per-server `tls { ca | fingerprint }`. IPC stays post-quantum.
- **Capability chain.** `cap_sys_time` must be on the binary, on `nos-sandbox-exec` (NO_NEW_PRIVS ceiling) and in the container (`SYS_TIME` in `docker-compose.yml` and `tools/e2e/src/docker.rs`), or exec fails with EPERM.
- **Certificates and the clock.** After a big step the watchdog mints every leaf again and re-signs the CRL (`Pki::clock_stepped`). The CA is never re-issued. `before_build_time` logic is `nos_daemon::clock`.
- `source-address` replaces the issue's `source-interface` (`bind(2)`, no rtnetlink). UDP and the NTS-KE TCP socket use `SO_BINDTODEVICE` to the table's VRF.
- `ponytail:` config polled every 10 s (no subscription); one poll round waits for its slowest server (2 s reply timeout); NTP names resolve every 5 min; no leap-second handling, no PTP, no server role.
