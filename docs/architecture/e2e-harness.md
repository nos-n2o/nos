# How the e2e harness drives NOS

Contributor-facing; moved from the root `CLAUDE.md` (#260). Phase list: [e2e-phases.md](../e2e-phases.md).

**How the harness drives NOS.** `nos-cli`'s interactive shell (reedline) can't be scripted over a plain pipe, so `nos-e2e` uses the REST API (`nos-restd`, see `rest/CLAUDE.md`) for everything:

- **Bootstrap.** REST only exists once the config pins it (`rest-api` on `rt1`), so a router's *first* config is seeded rather than sent: `nos-e2e` builds it in memory, writes it as `/var/lib/nos/configd/config.yaml` into the created-but-not-started container (`nos-configd` loads that path at startup), then starts it and polls `GET /v1/config` until the API answers. The pin stays in the config for every later provisioning, so REST stays up for the whole run.
- **Router start (#1757).** `World::start_many` (also behind `start` and `up`) removes the old containers, launches the new ones one after the other in the order given, then waits for all of them at once. Start routers that boot together in one call.
  - Polls run every 250 ms: the REST CA (60 s), `GET /v1/config` (120 s), and the log stream until it first opens (then 1 s).
  - Log settle: up to 60 s for the stream to deliver, then 400 ms with no new line, capped at 10 s on a started or restarted router (a 300 ms BFD session never goes quiet) and at 60 s when attaching to a running lab. A cap warns and names the most frequent line.
  - A start can return while the log stream is still behind, or never quiet: assert first with a wait on the event. A baseline taken before the first log wait on a peer event uses `count_fresh`, except on a router with a 300 ms BFD session (it always costs its 10 s cap): take `count` after a wait there.
- **Provisioning.** `nos-provision` (a lib plus a bin) owns the flag → `ConfigOp` mapping (`nos_provision::build_ops`). `nos-e2e` parses the same flags, opens a transaction over REST (`base=current`), applies the ops locally onto the returned `Config` (`ConfigOp::apply`), `PUT`s the config back (one request, or whole-subsection `PUT`s when it exceeds `nos-restd`'s 2 MiB body limit, e.g. tens of thousands of static routes, #754) and commits. The `nos-provision` *binary* (the same ops over `nos-configd`'s IPC socket) is still used by `tools/bench-bgp.sh`.
- **REST connection vs MTU (#1975).** `Rest` pools one HTTPS connection per router; `provision_flags_body` drops it before and after any `--mtu`/`--clear-mtu` edit, so no connection outlives an MTU change (its MSS would follow the old MTU). A failed request names the method, path and connection age.
- **Assertions.** Each router's logs are collected by a background task holding `GET /v1/logs/follow` (SSE) open, de-duplicating across reconnects — so assertions never depend on the `nos-logd` ring buffer not wrapping. Patterns are the old `grep` (POSIX BRE) patterns, matched against `<message> k=v k=v` (`logs::bre` translates them). Containers run with `RUST_LOG=debug` (not the daemons' default `trace`): at trace, serving the log stream makes `nos-restd` log poller activity that is forwarded and streamed again.
- **The one place REST can't be used** is checking what happens when REST itself goes away: the `rest` phase's "address not on the VRF is retried" and "unpinning stops the process and closes the port" checks run on a throwaway `router-r` container and read its `docker logs` (through `bollard`), since the API and its log stream are exactly what those checks sever.
- Containers run with a read-only rootfs and a `/tmp` tmpfs (`Dock::start`), mirroring `docker-compose.yml`; the seeded config lands in the `/var/lib/nos` volume, in `configd/`. `Dock::exec` runs as the client user `nos`; `exec_root` is for signalling a daemon (each role has its own uid) or reading its private state.
- Router containers run with `apparmor=unconfined` and explicit path lists: Docker's default masked paths, read-only `/proc/sys/*` except `net`, so the daemons write `/proc/sys/net` and nothing else (#1869, #1872). `docker-compose.yml` still uses `systempaths=unconfined` (it has no field for path lists); `interface-sysctl` proves the hardened form. Tested without AppArmor only.
- The image is **not** built by the harness: run `make docker-build` first (nos-os' dev container, see [development](development.md)) — CI already builds `nos:local` through nos-os' `images.yml`.
- **Per-worktree image (#1048).** `nos-e2e` runs the image named by `NOS_E2E_IMAGE` (default `nos:local`) for every NOS container, including `router-r` and restarted routers. Two worktrees must not share the mutable `nos:local` tag: build `make docker-build IMAGE=nos:issue-<N>` and run `NOS_E2E_IMAGE=nos:issue-<N> cargo run -p nos-e2e -- <phase>`; `make e2e-preflight IMAGE=nos:issue-<N>` checks that image.
- `make e2e-preflight` (`tools/ci/e2e-preflight.sh`, the same script `verify-e2e.yml` runs before the harness) checks the host has every kernel module the lab needs and that the image's `nos-ribd` still carries its `cap_net_admin` file capability — run it when `up` fails with "REST API never came up". Which modules, which phases each blocks, and how to load them: [Host kernel modules](#host-kernel-modules).
- **Reset between units (#1763).** A group runs as units: `up`/`established`, then each chain head with every phase whose `Requires` names it (transitively; `phases::order::units`, read from the table of [e2e-phases.md](../e2e-phases.md)). Before each unit the runner resets the lab, so no phase cleans up after itself for order's sake:
  - Untainted: one REST commit per router puts the running config back to the seed `up` booted with (`router::seed_config`, shared with `Router::launch`; the users are kept), then REST answers, BGP is Established on both and the log store is quiet (`Logs::barrier`). Phases take their own baselines after that.
  - Tainted: a fresh lab (`down`, then `up`, `established`). Every `Dock` call that changes the lab outside the config taints it (container start/remove, network connect/disconnect, volume, `exec_root`, `restart`, helper `ip`/`in_netns`, upload), and so does a failed or timed-out phase; the taint is derived from the calls, so no phase declares anything.
  - Before a `self-contained` unit (it starts its own routers): the fresh lab when tainted, else nothing.
  - Each reset logs `reset before <phase>: config|fresh lab|none, took <n> ms`.
  - Inside a unit nothing is reset: a dependent runs on the state of what it requires. When a phase fails (keep-going), every phase that requires it is `SKIPPED (requires X failed)` instead of failing as a cascade; the summary counts them apart.
  - Declare `Requires` honestly: a phase that relies on an earlier phase's state without naming it now runs on a reset lab.
- **Shuffle.** `NOS_E2E_SHUFFLE=<seed>` runs the units of a group (not `up`/`established`, not the phases inside a unit) in a seeded order and logs `shuffle seed <n>: <unit heads>`; a failed result line ends with `(seed <n>)` so the run can be replayed. Unset is table order. CI: dispatch input `shuffle` (cell `i` uses seed + `i`); the nightly is never shuffled.
- **Foreign kernel routes (#1514).** `nos-ribd` leaves routes of another `rtm_protocol` alone: a phase that needs one in a ribd table runs the lab-only `nos-route-stub add|del|has` (`tools/route-stub`, as root via `exec_root`; the image has no `ip`) and deletes it on every path. Never use protocol 200: it is ribd's own and is removed as unwanted.
- **OOM check (#1886).** A phase fails when a NOS router logged an OOM kill since the last check.
  - What is read: `oom_kill` of `/sys/fs/cgroup/memory.events` in each router (`docker exec` as root, 30 s limit). Not `oom` (the cgroup hit its limit) and not `oom_group_kill`. `oom_kill` also counts a host-wide OOM kill. A stopped router is read through `State.OOMKilled`. cgroup v2 is required.
  - When: after every phase (outside its time limit), before `Dock::container_remove_raw` removes a router, before `Dock::restart`, and once after `down` (a kill there fails the group). A new `World` reads once and drops the result, so kills of an older lab are not blamed. A kill after the check of phase N shows in the next check ("since the last check").
  - What fails: a counter that cannot be read, a failed container list, and a router the harness holds that the check did not read. Only containers with the `nos-e2e.router` label (set by `Dock::start`) are read: helper, FRR and stub containers have no cap.
  - The message starts with the router name (`router-b: OOM kill since the last check (oom_kill 0 -> 2; memory.events: ...)`), so the log dump picks it. No allow list: a phase that kills a daemon on purpose uses `kill -9`, which is not an OOM kill.
  - Not covered: userspace killers (`systemd-oomd`) and containers without a cap. Unit tests (`oom.rs`, `oom_tests.rs`) run against a fake Docker server (`fake_docker.rs`); no phase causes an OOM on purpose.
- **OSPF timers (#1751).** The harness gives every OSPF and OSPFv3 profile it creates, and every virtual link, hello 1 / dead 10 when the phase sets neither (`OSPF_HELLO_SECS`, `OSPF_DEAD_SECS`; the product default is 10/40). Adjacencies and the broadcast wait timer (equal to the dead interval) then take seconds.
  - The fill runs in `Router::edit` and in the seed build (`fill_ospf_timers` in `router.rs`). An existing profile is never changed. A profile that sets one timer keeps the product default for the other, so an override at creation passes both (`--ospf-profile-hello-interval` with `--ospf-profile-dead-interval`, and the `ospfv3` pair). A virtual link is filled again after every set, because `SetVirtualLink` resets its timers.
  - A phase that changes the hello interval restores both timers (`ospf`, `ospfv3`, `abr`: broken 5/10, restore 1/10). `ospf-forged-lsa` and `ospf-aging` set 1/40 where they create the profile (a frozen daemon must stay silent). `ospf-bfd` and `ospfv3-bfd` switch the lab to 10/40, wait until it is settled, run, and restore 1/10 (also on failure). `ospfv3-graceful-restart` runs at 10/40 and restores 1/10. `ospf-flood` and `ospfv3-flood` wait for the LSAs to settle before their quiet baseline, and `ospfv3-mtu-pagination` starts router-b only after router-a holds its AS-external LSAs: with hello 1 the adjacency otherwise beats them. FRR phases set `ip ospf hello-interval 1` and `dead-interval 10`.
  - BGP has the same kind of default: `connect-retry-time` 3 s on every peer-group (root `CLAUDE.md`).

## Third-party fixtures (#1848)

- `phases/thirdparty.rs` starts them (`tp_start`, `tp_until`, `tp_json`, `tp_dump_on_err`); `frr.rs` keeps the `frr_*` names. Their container names are in `consts::THIRD_PARTY` (no `nos` user for `Dock::exec`).
- Pulled images (FRR, FreeRADIUS, SR Linux) are pinned by digest and pulled with 3 tries (5 s, 15 s). Built images: `nos-e2e-l2peer` (Debian + iproute2 + lldpd, base by digest) and `nos-e2e-tacplus` (tac_plus-ng from a commit tarball, `sha256sum -c`), like mstpd. Not shipped.

## Parallel labs (#1049)

Three labs run side by side on one docker host (`NOS_E2E_LAB=<k>`, `k` in 0..2); lab 0 is the historical lab, byte for byte, and is what CI uses.

- **Slots.** `tools/ci/e2e-lab.sh acquire` takes the first free slot (`${XDG_CACHE_HOME:-$HOME/.cache}/nos-e2e/lock.<k>`, on disk, never `/tmp`, `NOS_E2E_LABS`, default 3), records worktree/pid/start time and prints `k`; `release <k>` frees it; `status` lists the slots and flags one whose pid is gone as STALE. Run every `nos-e2e` command of one session with `NOS_E2E_LAB=$k`. The lock spans several `cargo run -p nos-e2e` invocations (`up`, phases, `down`), so it is a script convention, not harness code. A caller whose shell exits between commands (an agent) is flagged STALE too: check `docker ps` for `l<k>-` containers before releasing.
- **Failure dump.** A failed group dumps `docker logs` of the one container the error names, from the start of the failing phase (10x the tail); with no culprit in the message, every container's tail.
- **Time limits (#1753).** A phase, alone or in a group, fails with `phase <name> timed out after <n>s` after 900 s (`evpn-l3-chunked` 1800 s; `phase_limit` in `tools/e2e/src/main.rs`). `NOS_E2E_PHASE_TIMEOUT_SECS=<n>` replaces every limit; 0 or a non-number fails at start.
  - In a group it is an ordinary phase error (dump, or keep going in the same lab). A single phase gets no dump: the containers stay up for `nos-e2e logs`.
  - The failure dump is given up after 120 s. A `verify` job of `verify-e2e` is cancelled after 180 min.
  - Not covered: a timed-out phase runs no cleanup (an `exec` command goes on in its container; a router being (re)started can be missing for later phases). A blocking call is not interrupted (`yanglint`; a stuck helper-build `flock` can also delay the exit). A group has no total limit outside CI. `down`, `logs`, `logd-mem` and `mem-wave` have no limit.
- **Keep going (`NOS_E2E_KEEP_GOING=1`).** Set by the nightly only (`schedule`; PRs, dispatch and local runs stay fail-fast). A failing phase is recorded, its docker logs are dumped right then (from that phase's start) and the next phase runs; `up`/`established` stay fatal.
  - After the group a summary lists every phase `OK`/`FAILED`; exit is non-zero with `N phase(s) failed, first <phase>: <err>`. `all` then runs every group.
  - Failures after the first are tagged `may be a cascade`; the reset before the next unit removes what a failed phase left (it taints the lab), and its dependents are skipped. Fix the first failure and re-run.
  - `tools/ci/e2e-result-line.sh` reports the first failed phase. Its 5th argument names a `.phases` file (#1758): one `<phase> | <error>` line per `FAILED` summary line, empty when every phase passed, absent without a summary. `verify-e2e` uploads it with the result line.
- **Names.** At the `Dock` boundary (`tools/e2e/src/docker.rs`) every container, network and volume name gets the prefix `l<k>-` for `k>0` (`l1-router-a`, `l1-nos-verify-net`); phases keep writing `"router-a"`. `router-r`'s `docker logs` and the `nos` uid rule see the unprefixed name.
- **Labels.** Every container, network and volume carries `nos-e2e.lab=<k>`, and `down` / group teardown remove everything with that label, so one lab's `down` never touches the other's. A container from before #1049 has no label: remove it by hand once.
- **Subnets.** Docker rejects overlapping pools, so each network with explicit IPAM moves with `k` (`tools/e2e/src/lab.rs`, the `Addr` constants in `consts.rs`; use `.s()` for a `&'static str`, `{ADDR}` in `format!`): `10.50/51/52.x` becomes `10.60/61/62.x`, `fd00:10:50::` `fd00:10:60::`, the CE/L3 networks `198.18.x` `198.19.x`, `fd18:`/`fd19:` `fd28:`/`fd29:`; lab 2 is `10.70`, `198.20`, `fd38:`/`fd39:`. A new explicit subnet must be an `Addr`, never a literal. Auto-allocated networks and addresses inside containers need nothing.
- **Third-party peers and provenance.** GoBGP (release tarball), FRR and ExaBGP are fixtures, never shipped. `stp-mstp-interop` runs mstpd (https://github.com/mstpd/mstpd, GPL-2.0-or-later) in `router-m`: tag `0.2.0`, tarball sha256 pinned in `consts.rs` and checked with `sha256sum -c`, image `nos-e2e-mstpd:0.2.0` built by the harness. **It is patched at build time** (two `sed` edits of `packet.c`: the packet socket is `ETH_P_ALL`, `PACKET_OUTGOING` frames are ignored): in a container netns the kernel has no user-space STP, and a bridge with `stp_state 0` consumes BPDUs before mstpd's `ETH_P_802_2` socket. A tc `flower` drop of 01:80:C2:00:00:00 at each port's ingress (after the AF_PACKET tap, before the bridge) keeps the bridge from flooding BPDUs between the two links. It needs `NET_ADMIN`, `NET_RAW` and `SYS_ADMIN` (mstpd's `mstpctl` replies carry `SCM_CREDENTIALS`). It needs `cls_flower` and `act_gact`, as `nos-acld`'s phases do. mstpd's README calls its MSTP "mainly untested" and it is 802.1Q-2005: a disagreement is decided from the standard.
- **Ports, netns, images.** No port is published (REST goes to the container IP) and veths are created into each container's netns by pid, so nothing collides on the host. The NOS image is per lab (`NOS_E2E_IMAGE`). The shared helper images (`nos-e2e-gobgp:local`, FRR, the netns helper...) are built or pulled under an `flock` on `${XDG_CACHE_HOME:-$HOME/.cache}/nos-e2e/helper-build.lock`, so two labs never race on a tag. The netns, Python and host helper images are built on first use; a new image run through `ip`/`in_netns` needs a row in `helper_dockerfile` (`tools/e2e/src/docker.rs`).
- **Memory** (peak summed `docker stats` of one lab's containers, sampled every ~3 s):

| Group | Peak (MiB) | Containers at peak |
|---|---|---|
| `base` | 397 | 2 |
| `drivers` | 198 | 2 |
| `ospf-suite` (now the `ospf-*` shards) | 457 | 5 |
| `multi` (now the `multi-*` shards) | 290 (stopped by #928 at `vpn`, so a lower bound) | 6 |

  Measured with two labs running at once on the 31 GB, 24-core host; `tools/ci/e2e-lab.sh` now has three slots (`NOS_E2E_LAB=0|1|2`). A lab of the measured groups is under 0.5 GB (not `evpn-l3-chunked`, which `multi` had not reached: it needs several GB, see [e2e-phases.md](../e2e-phases.md)), far below the ~8 GB threshold at which `multi` would be kept to slot 0, so every group may run on any slot, and the third slot fits memory-wise (the per-container cap is the limit, not the sum: 2 GiB, and 4 GiB for the `evpn-l3-chunked` routers, `CHUNKED_MEMORY`). The host's real consumers are the implementers' release builds (`CARGO_BUILD_JOBS=8` while several labs are up).

## Build requirements (#1250)

- `nos-e2e` links `ssh2` (libssh2) against the system OpenSSL: the host needs `libssl-dev` and `pkg-config` to build it (Debian/Ubuntu: `apt install libssl-dev pkg-config`; Fedora: `openssl-devel pkgconf`). `ci.yml` and `tools/ci/Dockerfile` install them.
- Why not `russh`: its `russh-util` pulls `chrono` (RUSTSEC-2026-0543). libssh2 cannot open `direct-streamlocal`, so `ssh-login-shell` checks `sshd -T` for `allowstreamlocalforwarding no` instead.

## Host kernel modules

A container cannot `modprobe`, so the docker host must have every module the lab uses; a missing one makes a phase fail like a product regression (`stp-mstp`, `ospf-graceful-restart`, `vpn` did on a host without `cls_fw act_skbedit act_sample psample mpls_router mpls_iptunnel`, #897). The per-phase table is in [e2e-phases.md](../e2e-phases.md#kernel-modules).

- Load them once: `sudo modprobe -a vrf dummy bonding vxlan 8021q bridge ipip cls_flower cls_fw act_skbedit act_mirred act_gact sch_ingress cls_u32 act_sample psample mpls_router mpls_iptunnel`. Without `-a` every name after the first is taken as a parameter of the first.
- Load them at every boot: put one module name per line in `/etc/modules-load.d/nos-e2e.conf` (same list), then `sudo systemctl restart systemd-modules-load`.
- Load `mpls_router` before the lab starts: `/proc/sys/net/mpls` only exists in network namespaces created after it loads.
- Check: `make e2e-preflight` exits 1 naming every missing module and the phases it blocks. Built-in modules count (`modules.builtin`). `NOS_E2E_PREFLIGHT_ASSUME_MISSING="cls_u32 psample"` makes it pretend those are absent, to see the message.
- A failed `nos-e2e` run checks the same list on its own host and prints the missing modules that block the phases it ran (`tools/e2e/src/modules.rs`); no output means the modules are not the cause.
- Add a module (a feature needing a new tc action, as `act_mirred` was for #865/#891): one row in the `table` of `tools/ci/e2e-preflight.sh` (the script and `nos-e2e` both read it), one row in the table of `docs/e2e-phases.md`, and the module in the `modprobe` line and snippet above. `cargo test -p nos-e2e` fails if a row names an unknown phase.

## Diagnosing and measuring flaky checks

- **Negative checks (#1767)**: "X did not happen" needs a signal that the daemon processed the stimulus, not a window.
  - `assert_absent_after(marker, marker_base, pattern, baseline)` waits for a positive marker line, lets the store go quiet (`Logs::barrier`), then counts `pattern` once; `assert_absent(pattern, baseline)` when the phase already awaited the marker.
  - Markers: a line the daemon logs once it processed the change (`policy changed in place`, `config resolved`, `spanning tree plan updated in place`), or a marker sent after the stimulus through the same ordered channel: `Router::add_marker_static(n)` adds `marker_prefix(n)` (`100.127.<n>.0/24`), and its `learned`/`added route` line on the peer proves every earlier UPDATE on that session was processed. Each check takes its own `n`.
  - REST counters: `snapshot` + `assert_unchanged(path, before, extract)`; for "no session reset" `bgp_flaps()` before the stimulus and `assert_no_flap(before)` after (a reset moves `flap_count` at once; the `established` line comes a connect-retry later).
  - `assert_quiet` (a timed window) stays only with `// timer: <name> <value>` (a protocol timer is the subject: MRAI, damping, hold, GR, dead interval) or `// quiet: <reason>` (no sound marker yet) on the line above; a unit test enforces it in the phase files of `rpl`, `drivers`, `multi-*`, `ospf-*` and `base`. Baselines: `count_fresh`, never 0, scoped patterns.
- **Races found in `multi` (#1753)**: each looked like a product failure and was a harness race.
  - A commit reply does not wait for the daemons: `evpn-esi-auto` polls `GET /v1/lacp` until the aggregate has an `actor_key` (`nos-lacpd` applies the diff after the reply).
  - A NIC reconnected to a docker network may be enslaved by `nos-interfaced` before the harness reads it, and a bond slave's `address` is the bond's: `link_back` reads `bonding_slave/perm_hwaddr` first.
  - A helper container must not hold the gateway address (`10.50.0.1`, the harness host) with ARP defaults: it answers and announces it, and the routers send their REST replies to it for about 30 s, so log lines never arrive. `evpn-esi`'s FRR PE gets `arp_ignore=1` and `arp_announce=2` before it adds the address. Probe: `ip neigh show <gateway>` in a router's netns (helper `NETNS_HELPER_IMAGE`).
  - Two snooping bridges with queriers on one stretched domain: the Linux bridge floods one's queries over the VXLAN, and, when it arrives first, the other sends no query of its own to its local ports and ignores IGMP leaves (seen in a capture on `vx10100` and `bond1`: no group-specific query after the leave). This was a product gap, fixed in `nos-fdbd` (it drops the peer's queries on `vx<vni>`'s ingress, `docs/protocols/evpn-vxlan.md`); `evpn-mcast` keeps both queriers and reads the drop counters back.
- **Failure output**: `assert_quiet` lists each offending line as `+<ms>ms <line>` (offset from the baseline-th match, or the last stored line when the baseline is 0; max 10 lines, then "and N more") plus the window. `wait_new` and `assert_quiet` log `baseline=<n>` when they start; `wait_new`'s timeout error shows the last 3 matching lines, so a stale-line false pass is visible.
- **`Logs::barrier`**: returns when the store length is unchanged for 2 consecutive 250ms polls (capped at 10s, then it warns and returns). It is quiescence, not a guarantee that every line was delivered.
- **`ip link set down` stimuli (#1338)**: `nos-interfaced` re-ups every configured link on its 10 s reapply tick, undoing the cut inside a 5 s wait. Sync the cut to a fresh `reconciled interfaces` line on that router (`ospf.rs::sync_to_reapply`) before the `down`.
- **Soak**: `make e2e-soak GROUP=<g> N=<n>` (`tools/ci/e2e-soak.sh`) runs one group n times serially (groups create and tear down their own containers, so runs are independent). `GROUP` is one group of `nos-e2e groups`; `all` is not accepted (it is the groups in sequence, one soak per group).
  - A whole area in parallel: `make e2e-soak-parallel AREA=ospf N=10` (`tools/ci/e2e-soak-area.sh`) runs one `e2e-soak.sh` per shard of the area (every group equal to it or starting with `<area>-`), up to `NOS_E2E_LABS` at once, each on its own lab slot; a shard that finds no free slot waits for one. It prints each shard's soak table and `<area>: x/y shards passed`.
  - It acquires a lab slot (`tools/ci/e2e-lab.sh acquire`, [Parallel labs](#parallel-labs-1049)) for the whole loop, runs on it (`NOS_E2E_LAB`) and fails fast when every slot is held.
  - CPU: a soak pins every container of slot `k` (router, fixture, end host, helper) to cores `2k` and `2k+1` (`NOS_E2E_CPUSET`, `e2e-lab.sh cpuset <k>`), so a lab sees what a 2-vCPU runner sees and a soak reproduces CPU starvation. `NOS_E2E_CPUSET=` (empty) opts out; on a host with too few cpus the script pins nothing and says so. The banner and the first line of `results.txt` (`# cpuset 2-3`) record the value.
    - CI is the reference: its runners have 2 vCPUs and set nothing.
    - Limits: cpuset confines, it does not throttle (`--cpus` is a different effect); the cores are shared with the host's builds and the docker daemon; memory and disk speed differ.
    - Any `nos-e2e` command takes `NOS_E2E_CPUSET=<cpu list>` (`0-1`, `2,3`); a malformed value fails at start.
  - Output goes to `${NOS_E2E_SOAK_OUT:-${XDG_CACHE_HOME:-$HOME/.cache}/nos-e2e/soak}/<group>-<ts>/`: `results.txt` (`<i> PASS|FAIL <secs>s`, plus the failing phase and error on FAIL) and the logs of the last 3 failed runs (passing runs' logs are deleted).
  - The closing table counts failures per phase and error; paste it in the PR. Use N=10 to rank flaky checks; N=1 only proves the script.
- **Soak on GitHub runners (#1050)**: dispatch `verify-e2e` instead of holding the local lab (a 10-run soak is ~10 h locally, ~1 h on runners).
  - Dispatch: `gh workflow run verify-e2e.yml --ref <branch> -f group=base -f runs=10` (`group`: `all` (default), one group, an area word (`ospf`, `multi`, `pki`: every group equal to it or starting with `<area>-`) or a comma list such as `ospf,drivers`; `runs`: 1-20 per group, default 1; `ref`: branch/tag/sha to test, default the dispatched ref; `alert`: default false, see [Nightly alerts](#nightly-alerts-1760-1758)). The `plan` job expands `group x run` into the matrix; every cell is its own runner and runs the image and harness [built once for the run](#ci-builds-once-per-run-1750). The nightly schedule is `all` x 1.
  - Result: the `Results summary` job writes, per group, the soak format (`<i> PASS|FAIL <secs>s <phase> | <error>`, from `tools/ci/e2e-result-line.sh`, which `e2e-soak.sh` shares) and the per-check failure counts to the run's summary page. Cells use `fail-fast: false`, so one red run never cancels the rest.
  - Cost: every cell is a runner-job (artifact download, then the group), so `runs=10` of `ospf` is 5 shards x 10 runner-jobs plus the two build jobs; use `base` x 2 to check a change to the workflow itself.
  - Versus the local lab: a runner is a stock Ubuntu VM, so its kernel may lack modules the host loads by hand; the `tools/ci/e2e-preflight.sh` step (the `make e2e-preflight` script) fails the cell naming them before the group runs, so a preflight failure is not a flake. Timings differ from the local host (2 vCPU; a local soak pins 2 cores per lab to get closer, see Soak), so a check that is flaky only on runners is a real timing finding, not a runner bug.

## State before log lines (#1765)

- Assert on state first: `Router::wait_state(path, secs, pred)` polls `GET path` every 250 ms until `pred` holds on the JSON body. A transport error or a non-200 reply counts as "keep polling", so it survives daemon restarts and REST rebinds; the timeout error carries the last reply.
  - Built on it: `established` (`/v1/bgp/summary`), `wait_connected` and `wait_ospf_route_present` (`/v1/routes/rt1?prefix=`, `wait_rt1_candidate`), the OSPF/OSPFv3 `Full` checks (`/v1/ospf/neighbors`, `/v1/ospfv3/neighbors`, `router::neighbor_in`), the LACP member checks (`/v1/lacp`) and the MST region check (`/v1/spanning-tree/mst-config`).
- A log line only for what has no state: a transition (`reached full` after a re-form, `grace period entered`), a rejected packet (`instance id mismatch, dropping`), a line whose wording the phase checks, or a did-not-happen check.
- A state check passes at once when the state was already there: when the stimulus first destroys the state and then rebuilds it (a link-config change that re-forms an adjacency), wait for the transition line, not the state.

## PR gate (#1761)

- `verify-e2e.yml` runs on every non-draft PR (`opened`, `synchronize`, `reopened`, `ready_for_review`), only the groups the PR's paths need. A new push cancels the PR's stale run. Drafts run nothing: push once when ready.
- Path map: `tools/ci/e2e-paths.txt`, one rule per line, `<pattern> <group>...` or `<pattern> -` (no group). A pattern ending in `/` is a directory prefix, any other a shell glob on the whole path. Every matching rule adds its groups; a path that matches no rule runs `base`. `tools/ci/e2e-affected.sh <base> <head>` (or `-` with paths on stdin) prints the JSON group list.
  - A docs-only PR maps to no group: no runner starts and the gate passes.
  - A phase file maps to every group with a phase in it (`bgp.rs`, `drivers.rs` feed several).
  - A unit test (`cargo test -p nos-e2e`) fails when a rule names a group outside `phases::CI_GROUPS`, a CI group has no rule, or a workspace member directory has no rule: a new crate or shard must decide.
- Label `e2e-all` runs every group. The plan job reads the labels when it runs, so add the label, then push or re-run the workflow.
- `e2e gate` (job `e2e-gate`) always runs: it fails when a build or cell failed or was cancelled, and passes when they were skipped. It is the only job to make required (ruleset `master`, "Require status checks", context `e2e gate`, without "up to date"); it stays advisory for about 10 PRs first.
- A PR run is fail-fast (`NOS_E2E_KEEP_GOING` stays nightly or `keep_going` dispatch). The nightly is unchanged: it is the only run of every group on master and the only one that writes `ci-red` alerts.

## Phase time budgets (#1771)

- Every phase prints one line after its verdict: `[nos-e2e] phase <name> PASS|FAIL <secs>s (waits <w>s, quiet <q>s) budget <b>s [OVER]`.
  - `waits` is the summed time of every log wait (`wait`, `wait_new`), `quiet` the summed `assert_quiet` windows. Concurrent waits (`join_all` over two routers) add up, so `waits` can exceed the phase time. REST polls are not counted.
  - A timed-out phase prints a `FAIL` line too.
- Budgets: `tools/e2e/budgets.txt`, `<phase> <secs>`, sparse. A phase not listed has 60 s. A unit test keeps the file in `phases::ALL` order, every value above 60 s and at or under the phase's hang limit.
- An overrun prints `OVER` and warns; the phase still passes. `NOS_E2E_BUDGET_FAIL=1` makes it a phase failure (`phase X took 140s, budget 120s`). CI sets nothing yet.
- CI: each cell writes `e2e-result/<group>-<run>.times` (TSV, `tools/ci/e2e-phase-times.sh tsv`); the `Results summary` job renders the over-budget phases and the 10 slowest per group into the run summary and emits one `::warning::` per over-budget phase. `e2e-soak.sh` collects the same TSV in `times.tsv` and prints the over-budget phases.
- Measuring budgets: dispatch `group=all runs=3 keep_going=true` (`keep_going` sets `NOS_E2E_KEEP_GOING` for a dispatch, so a red phase does not leave holes), download the `.times` files, then `tools/ci/e2e-phase-times.sh suggest *.times` prints 1.5 x the worst sample, rounded up to 10 s, for phases above 60 s, in table order: paste it into `budgets.txt`.
- A new phase that takes more than 60 s adds a line and the PR says why; a PR that makes a phase faster lowers its line.

## Nightly alerts (#1760, #1758)

Two paths write `ci-red` issues. Both write through `tools/ci/ci-red.sh <title> <body>`: it comments on the open issue with that exact title, or creates it, with 3 tries on any `gh` error. A closed issue is never reopened: a signature that comes back gets a new issue.

- **In the run** (job `Alert on red` of `verify-e2e.yml`, `tools/ci/e2e-alert.sh <results-dir>`):
  - Runs on every scheduled run, green or red. A dispatch writes only with `-f alert=true` and a failed job.
  - Failure signature `<group>/<first failed phase>`, from the result lines: issue `e2e nightly: <group>/<phase>`. Cells with one signature give one write.
  - The report gives date, event, ref, tested sha, run, cells and the error line. The error is in a code block with its backticks replaced, so log text mentions nobody. It ends with `<!-- e2e-alert:red -->`.
  - Other failed phases (from `.phases`, so keep-going runs only): a comment on the signature's open issue. A phase with no open issue gets none: the report of the first failed phase lists it.
  - Fallback `verify-e2e red on <ref>`: names the failed or timed-out jobs that no signature covers (`plan`, `build-image`, `build-harness`, a cell with no result line or no phase, e.g. a failed preflight).
    - Scheduled runs only: a `cancelled` `verify` cell with no signature is named too (a hung group, or a run cancelled by hand: its alert job still runs). A dispatch ignores cancelled jobs.
  - `green for 3 nights` (scheduled runs only): the phase of an open signature issue passed in this run and in the 2 scheduled `master` runs before it. One comment per streak (the last `e2e-alert:red`/`green` marker of the issue says the state). The issue is never closed.
    - One run proves a pass with a `PASS` result line for the group, or with a `.phases` file that does not list the phase.
    - A run with no result for the group, or a failed download, ends the streak.
  - Errors: the job list and the issue list have 3 tries. A failed read or write never stops the writes that do not need it, and the job then fails. The reads of the green check have no retry: the next night checks again.
    - No issue list: no comment on other failed phases (the report lists them all) and no green check.
    - No job list: no fallback report.
  - Test it: `gh workflow run verify-e2e.yml --ref <branch> -f group=pki-suite -f alert=true` on a branch with a broken phase. A signature title has no ref, so pick a phase with no open issue, and close the test issues at once. A `verify-e2e red on <ref>` issue is per ref.
- **Watchdog** (`e2e-watchdog.yml`, `tools/ci/e2e-watchdog.sh`, daily at 22:17 UTC): writes `e2e nightly: did not run`, one comment per bad day, when:
  - no scheduled `verify-e2e` run exists, or the newest one was created 30 h ago or more;
  - no `verify` job succeeded in the newest completed scheduled run (the comment gives how many jobs got a runner; 0 = not started);
  - `Alert on red` failed in that run.
- A run still in progress at 22:17 is not examined.
- The watchdog reads the job names `verify` (prefix) and `Alert on red`: rename them in the workflow and the script together.
- Each of the two `gh` reads (run list, jobs of a run) has 3 tries. A read that still fails fails the watchdog job and writes no issue. It never counts as healthy.
- Test it: `gh workflow run e2e-watchdog.yml -f max_age_hours=0` simulates "no run" and writes the issue; close it at once.
- Limit: an account-level Actions block (billing or spending limit) also stops the watchdog. The GitHub billing mail is then the only signal.

## CI builds once per run (#1750)

- `plan` resolves `ref` to one sha. Every later job checks out that sha.
- `build-image` and `build-harness` run in parallel:
  - `build-image` calls nos-os' reusable workflow `images.yml` (pinned by commit, `packaging/nos-os.ref`): it pulls nos-os' published build image, builds this sha with the compiler and flags that ship (musl) and assembles the dev container as `nos:local`, uploaded as a zstd `docker load` tar (artifact `nos.tar.zst`).
  - `build-harness` runs `mbx build --release -p nos-e2e` (mbx `objects` cache, [CI cache](development.md#ci-cache-1750-1992)) and uploads the binary (artifact `e2e-harness`).
- Each `verify` cell downloads both, runs `docker load`, and starts the binary. It needs no Rust toolchain. The preflight step proves that the load kept the image's file capabilities.
- The binary reads `docs/yang/` through `env!("CARGO_MANIFEST_DIR")`: `build-harness` and `verify` must keep the same default checkout path.
- The harness artifact lives 1 day, the image 7 days (set by nos-os). After that, use "Re-run all jobs": "Re-run failed jobs" cannot download them.
- Image cache:
  - None for the image: nos-os' workflow has no secrets and no cache, so `build-image` compiles NOS from scratch on every run (nos-os docs/ci.md). Only the harness build is cached.

## LACP failure dumps and state barriers (#1337)

- A failed `assert_quiet`, `wait_lacp_ports` timeout or the looped-LACPDU check appends every `nos_lacp::`/`nos_interface`/`bond` line of the window with `+<ms>ms` offsets (`Router::lacp_dump`), because the pattern's own matches never show the dip behind them.
- Steps that follow a convergence use `lacp_settled` (all ports Distributing, in sync, no churn, held across one coalescing window), never a count of log lines that stopped growing.
- The `lacp` timers (3s fast `Current_While`, 8s churn) assume the routers get real CPU: do not run the phase below 2 full vCPUs per router container.
- A helper that takes over a veth (the kernel 802.3ad bond in `lacp_linux_peer`) must first delete the port's `Interface` (`nos-provision --delete-interface <name>`, repeatable): `nos-interfaced` re-applies every configured interface's master each 10 s and would release the helper's enslavement (#1332).

## Host tools

- `restconf-conformance` (#1177) runs `yanglint` (`libyang3-tools`; `libyang2-tools` on older Ubuntu/Debian) on the host as an independent oracle against `docs/yang/nos-config.yang`; it is never in the runtime image. A missing binary fails the phase (no silent skip). CI installs it in `verify-e2e.yml`; locally `apt-get install libyang3-tools`.

## Hand-added kernel routes (#1512)

- Never `ip route add` into a table `nos-ribd` owns (`rt1` is always table 100): its reconcile deletes every protocol-200 route it does not want (only the routes it owns), within milliseconds to 10 s.
- Put a test-only route in an unmanaged table (`ospf-sr` uses 200) and steer with `ip rule add to <host>/32 lookup 200 pref 900`: below the VRF l3mdev rule, so a VRF-bound ping still hits it; delete both on every exit path.

- **FRR interop.** `phases/frr.rs` holds the shared FRR helpers (`frr_start`, `frr_until`, `frr_vtysh_json`, `frr_dump_on_err`). The FRR copies in `bgp.rs`, `bfd_echo.rs` and `stp_interop.rs` are not migrated yet. Group `interop` runs the third-party OSPF and BFD phases (`ospf-*-frr`, `ospfv3-*-frr`, `bfd-*-frr`, see [e2e-phases.md](../e2e-phases.md)). FRR has no BFD authentication, so `bfd-auth-frr` is a unit test with fixed vectors in `bfd/src/auth.rs`.

## Independent phases: fresh lab, standby lab, events (#2035)

- **Rule.** A phase waits on the order of typed events (`GET /v1/events`, [events.md](events.md)) or on REST state, never on a window. `tools/e2e/log-allow.txt` counts the log-regex calls and sleeps still left per phase file; a count may only go down (`lint_tests.rs`, `NOS_E2E_BLESS=1` rewrites it). `# pace: <why>` marks traffic pacing in a Python helper.
- **Fresh lab per unit** (`NOS_E2E_FRESH=1`, off by default): the reset removes the lab and starts a new one instead of re-seeding the config. Each group ends with `resets: n fresh (total, mean)`.
- **Fixtures** (`NOS_E2E_FIXTURES=1`, with the orchestrator): every phase runs on its own lab, preceded by its `Requires` chain as the fixture (`order::independent_units`). A chain head repeats once per dependent; extract the head's setup into a cheap fixture when that costs too much.
- **Standby lab** (`NOS_E2E_STANDBY=1`, `NOS_E2E_STANDBY_LAB=<k>`): `orchestrate.rs` runs each step as its own `nos-e2e` process on one of two lab slots (the lab id is process-wide). While unit N runs, the lab of unit N+1 boots on the other slot, only when neither unit has a timer check (`phases::TIMER_PHASES`, the `## Timer phases` list in [e2e-phases.md](../e2e-phases.md)). The used lab is removed in the background, never during a timer unit.
- **Start cost** (`rpl`, per fresh-lab reset): down 0.9 s, up 4.3 to 4.8 s, wait for Established 3.0 s, log barrier 1.25 s, 9.5 s in all. The lab now sets `connect-retry-time` 1 s (was 3 s): the session is up when `up` returns, so the wait is 2 ms and a fresh reset is 5.6 s on average (7 fresh resets, 39.8 s, `rpl` wall 281 s against 271 s on the old path). Both routers start in parallel, and a fresh lab skips the log barrier.
- **Measured on `rpl`, before that change** (9 units, mostly cheap config resets, one run each): old path 271 s (6 config resets of 0.5 to 3.3 s, 1 fresh lab of 10.1 s); fresh lab per unit 306 s (7 resets, 67.8 s); orchestrator 299 s (waited 33.5 s for labs). So for a config-reset group the fresh lab costs +10 % even with the standby; the windows the conversion removes must pay for it (acceptance run numbers).
- **Measured on `multicast`** (`multicast` group, 4 units, 2 pinned cores per lab, one run each): old path 487 s (3 fresh-lab resets of the 4, 30.1 s, because those phases touch docker); orchestrator 487 s (waited 21.4 s for labs). Both slots share the cores, so a boot slows the phase beside it a little.

