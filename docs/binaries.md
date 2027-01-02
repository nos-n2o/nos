# Inputs of every NOS binary (#1214)

Audit of every flag and environment variable of every binary the nos-os image ships (`packaging/manifest.json`) (`nos`'s own table: [cli.md](internals/cli.md#input-inventory-of-nos-1214)). Sources: each `*/src/main.rs` `clap` struct, `watchdog/src/{main,supervisor,instances}.rs`, `tools/e2e`, `tools/nos-provision`, `docker-compose.yml`, `packaging/manifest.json`, `watchdog/tests/it/system.rs`.

- **Gated** = exists only in a `dev-args` build (per-crate cargo feature, list in `tools/ci/dev-features.txt`). A release binary rejects the flag (clap `unexpected argument`, exit 2) or ignores the env var. How to build with it: [development.md](architecture/development.md).
- **Kept** = available in every build.
- Classes: **operator** (documented, typed by an operator), **supervisor** (`nos-watchdogd` passes it to a child), **e2e/dev** (only tests, the e2e harness or a developer).

## How the harness starts things

- `tools/e2e` starts one `nos-watchdogd` container per router from the lab image (entrypoint `nos-watchdogd --child-gid 991`) and appends `--logd-arg=--capacity=200000`, `--acld-arg=--flowspec-file=...` and per-phase `--<daemon>-arg=...` flags. It starts no daemon directly; the stubs below have their own entrypoints.
- The watchdog starts children with `--watchdog-socket`, `--log-socket`, per object `--table`/`--instance`/`--domain`, `--listen-socket` as needed, and clears their environment except `RUST_LOG`, `PATH`, `TZ` (and `NOS_LACP_CHURN_SECS` in a `dev-args` build).
- `watchdog/tests/it/system.rs` runs the real binaries with relocated sockets/dirs and `--driver=noop`; it is built only with the dev features.
- Images: `make docker-build` = nos-os' dev container, dev features, the six stubs (`nos-rtr-stub`, `nos-route-stub`, `nos-radius-stub`, `nos-tacacs-stub`, `nos-ztp-stub`, `nos-ntp-stub`), `nos-provision`, `pamtester` (e2e, `bench-bgp.sh`); `docker-compose.yml` = nos-os' prod container, no dev flags, no stubs.

## Flags common to the daemons (kept)

| Flag | Binaries | Class | Used by |
|---|---|---|---|
| `--watchdog-socket <path>` | every daemon except `nos-watchdogd` | supervisor | watchdog passes it; system test relocates it |
| `--log-socket <path>` | every daemon except `nos-logd` | supervisor | watchdog passes it |
| `--listen-socket <path>` | acl, bfd, interface, lacp, lldp, log, radv, stp, bgp, ospf, ospfv3, rib, fdb | supervisor | watchdog passes it; system test |
| `--table`, `--instance`, `--domain <name>` | rib/rest/ssh, bgp/ospf/ospfv3, fdb | supervisor | watchdog passes the one it spawns for |
| `--profile-memory-out` | bgp, config, log, rest | dev | exists only in a `dhat-heap` build (its own feature); `bench-bgp.sh` |

## Gated (`dev-args`)

| Binary | Flag / env | Used by |
|---|---|---|
| `nos` | `--watchdog-socket`, `--pki-ca` | `cli/tests/it/login_shell.rs`; a relocated `--pki-dir` |
| `nos-ribd`, `nos-interfaced`, `nos-fdbd`, `nos-acld` | `--driver linux\|noop` (default `linux`; `noop` is log-only) | `watchdog/tests/it/system.rs` |
| `nos-ribd` | `--redistribute-chunk` (hidden) | e2e `ospf-push-chunked` |
| `nos-ribd` | `--test-ilm` (hidden, repeatable) | e2e `mpls-ilm` |
| `nos-ribd` | `--inline-multipath` (hidden; SIGUSR1 turns nexthop groups back on) | e2e `ecmp-nexthop-groups` |
| `nos-acld` | `--flowspec-file` (hidden) | e2e: every router starts with it; the `acl` phase writes the file |
| `nos-bfdd` | `--unsolicited-age-secs` (hidden, minimum 1; unset: 60 s) | e2e `bfd-unsolicited` |
| `nos-ospfd`, `nos-ospfv3d` | `--lsa-age-multiplier` | e2e `ospf-aging` |
| `nos-isisd` | `--isis-age-multiplier`, `--isis-spf-delay-ms` | e2e `isis-frr-lsp` |
| `nos-ospfd`, `nos-ospfv3d` | `--dbd-fault`, `--push-chunk` (hidden) | e2e `ospf-dbd-pagination`, `ospf-push-chunked`, `ospfv3-mtu-pagination` |
| `nos-ospfv3d` | `--originate-lsinfinity`, `--router-lsa-max-links` (hidden) | e2e `ospfv3-lsinfinity*`, `ospfv3-router-lsa-split` |
| `nos-lacpd`, `nos-watchdogd` | env `NOS_LACP_CHURN_SECS` (read by lacpd, forwarded by the watchdog) | e2e: set to 8 on every router |
| `nos-watchdogd` | `--no-heartbeat-kill` | debugging under a debugger; no test |
| `nos-watchdogd` | `--no-sandbox` | `watchdog/tests/it/system.rs`: runs daemons from a target dir, outside `/usr/local/bin` |
| `nos-watchdogd` | `--pki-user-cert-limit` | e2e `pki-rotation` (5), `pki-crl` (30,000); limits IPC certificates and REST sessions (#1881, #1887) |
| `nos-provision` | `--pki-cert-out`, `--pki-cert-in`, `--renew-probe`, `--renew-burst` | e2e `pki`, `pki-rotation`; `--renew-burst` e2e `pki-crl` (#1754) |

## Environment variables read outside `dev-args`

These three are read by `nos-proto` in any build, but the watchdog clears every child's environment, so they reach a supervised daemon only through the hidden flags (`--push-chunk`, `--redistribute-chunk`). They matter in unit tests and in a daemon started by hand. Defaults and meaning: [config-protocol.md](architecture/config-protocol.md).

| Variable | Read by | Effect |
|---|---|---|
| `NOS_OSPF_PUSH_CHUNK` | `nos_proto::rib` | routes per `PushOspfRoutes` frame |
| `NOS_REDISTRIBUTE_CHUNK` | `nos_proto::bgp` | routes per `RedistributeUpdate` frame |
| `NOS_EVPN_PUSH_BYTES` | `nos_proto::fdb` | encoded bytes per `EvpnUpdate` frame |

Deleted: `nos-ribd --startup-hold` (no user).

## Kept

| Binary | Flag / env | Class | Used by |
|---|---|---|---|
| `nos-watchdogd` | `--sandbox-exec` (default `/usr/local/bin/nos-sandbox-exec`; a path override, not an off switch) | operator | manifest default |
| `nos-watchdogd` | `--<daemon>-bin`, `--<daemon>-arg` (configd, bgpd, ribd, fdbd, ospfd, ospfv3d, isisd, restd, sshd, interfaced, logd, lacpd, lldpd, bfdd, stpd, acld, radvd) | operator | e2e (every `--*-arg` above), `bench-bgp.sh`; root-only opaque passthrough, the carrier of every child dev flag |
| | `--<daemon>-listen-socket`, `--config-socket`, `--listen-socket`, `--log-socket`, `--run-dir`, `--state-dir`, `--users-dir`, `--pki-dir` | operator | system test relocates them; `--pki-dir` in `protocols/system.md` |
| | `--child-gid` | operator | manifest `entrypoint` (991) |
| | `--pki-leaf-lifetime`, `--pki-rotate-every`, `--pki-ipc-session-max`, `--pki-user-lifetime`, `--pki-rest-session-max` | operator (tunables) | e2e `pki-rotation` (leaf, rotate, ipc-session-max) |
| | env `RUST_LOG`, `PATH`, `TZ` | operator | `bench-bgp.sh` (`RUST_LOG`) |
| `nos-configd` | `--listen`, `--config-file`, `--user-ids-file`, `--passwd-file` | operator/supervisor | watchdog; e2e seeds `--config-file`; system test |
| `nos-configd` | `--reset-admin` (offline admin password reset, root, router stopped; #1917) | operator | e2e `pki` |
| `nos-watchdogd` | `--reset-admin`, `--admin-socket` (online admin password reset, root; #1917) | operator | e2e `pki` |
| `nos-ribd` | `--table-registry-path` | operator | system test |
| `nos-interfaced` | `--bridge-registry-path`, `--port-aggregate-registry-path` | operator | system test |
| `nos-fdbd` | `--df-wait` | operator | e2e `evpn-esi` (`--fdbd-arg=--df-wait=12`) |
| `nos-logd` | `--log-store-path`, `--capacity` | operator | e2e `--logd-arg=--capacity=200000` on every router |
| `nos-ospfd`, `nos-ospfv3d` | `--dbd-max-headers`, `--state-dir` | operator | e2e `ospf-dbd-pagination` (headers) |
| `nos-sshd` | `--sshd-bin`, `--run-dir`, `--max-connections` | operator | defaults only in e2e (`ssh-login-shell`) |
| `nos-bgpd`, `nos-restd`, `nos-lldpd`, `nos-radvd`, `nos-bfdd`, `nos-stpd` | only the common flags | | |
| `nos-provision` (lab image only, `stub` feature) | `--login-user`, `--login-password`, env `NOS_LOGIN_PASSWORD`, `--watchdog-socket`, `--pki-ca`, `--config-socket`, ~300 config-building flags | operator/dev | `bench-bgp.sh`, system test, e2e `pki`/`pki-crl` (`run_provision`); e2e config seeding reuses `build_ops` |
| `nos-sandbox-exec` (both images) | `--profile <name> -- <program> [args...]` | supervisor | the watchdog execs every daemon through it |
| `nos-rtr-stub` (lab image only) | positional `<listen> <prefix> <max-len> <asn> [<md5-key> <client-ip>]` | e2e/dev | `rpki` phase |
| `nos-route-stub` (lab image only) | positional `add\|del <prefix> <gateway> <table> <proto>`, `has <prefix> <table>` | e2e/dev | `foreign-route` phase |
| `nos-radius-stub` (lab image only) | `--listen`, `--secret`, `--user name:password:role` | e2e/dev | `aaa` phase |
| `nos-tacacs-stub` (lab image only) | `--listen`, `--key`, `--user name:password:role` | e2e/dev | `aaa` phase |
| `nos-ztp-stub` (lab image only) | `--ip`, `--offer`, `--scheme`, `--host-name`, `--spki`, `--file-sha`, `--config-b64`, `--no-url`; `client <iface> <mac>`; `lease --iface --ip --offer [--lease --t1 --t2 --router --classless --offer6]` | e2e/dev | `ztp`, `dhcp-relay`, `dhcp-client` phases |
| `pam_nos.so`, `libnss_nos.so.2` | none | operator | `pam`, `ssh-login-shell` |

e2e uses no flag of `nos-bgpd`, `nos-restd`, `nos-lldpd`, `nos-radvd`, `nos-bfdd`, `nos-stpd`, `nos-sshd` beyond the supervisor ones.
