# nos-watchdog — process supervisor, CA and login broker (`nos-watchdogd`)

Rules only; mechanisms are in [supervision](../docs/architecture/supervision.md), [endpoint broker](../docs/architecture/endpoint-broker.md), [IPC security](../docs/architecture/ipc-security.md), [auth](../docs/architecture/auth.md), [pam](../docs/architecture/pam.md). Use `codegraph explore` for the module list.

## Supervision (`instances.rs`, `supervisor.rs`)

- The first diff on a connection is authoritative: it is synthesized against an empty config, so an object removed while disconnected is reconciled away (`instances.rs` `first_event`).
- `Modified` is a no-op at watchdog level (daemons re-resolve their own config), except for an opt-in `claim_label` family (`nos-restd`, `nos-sshd`): a claim flip spawns or stops (`apply_diff`).
- Backoff doubles from 1 s to 30 s and resets after a process ran `stable_after` 60 s (`BackoffPolicy`). A daemon with no `Heartbeat` for 20 s (`liveness_timeout`, `heartbeat.rs`) counts as dead.
- Stop is SIGINT (never SIGTERM, see the `main.rs` doc comment), then 10 s, then kill (`shutdown_child`). Keep `stop_grace_period: 15s` in `docker-compose.yml`.
- Identity goes on stdin: `ProcessSpec::with_identity(pki, role, name)`, then `with_role_uid`: the role is the key, so the uid cannot disagree with the certificate. `with_sandbox` is a no-op for `Sshd` (it needs root).

## Uids (`uids.rs`)

- `role_uid` is exhaustive: a new `Role` does not compile without a uid. 16 roles have one (`Sshd` is 0); `Watchdog` and `User` have none. New roles append, never renumber.
- Every non-zero uid needs a `useradd` line in the `Dockerfile`; `dockerfile_useradd_lines_match_the_table` pins it.

## Broker (`broker.rs`)

- `allowed(peer, &request)` has no wildcard arm: a new `WatchdogRequest` must be classified. An unauthenticated peer may send only `Login`, `LoginTicket`, `RedeemTicket`. `ResolveEndpoint`: any authenticated peer. `AccountCommit`/`AccountCommand`: `configd`. `RenewCert`: `User`. `IssueRestServerCert`/`RestLogin`/`RestRenew`/`RestCertCheck`: `restd`. `Heartbeat`: any role but `User`.
- `ResetAdminPassword` (#1917) is refused on the broker socket for every peer; only the root-only admin socket (`admin.rs`, `0700` dir, `0600` socket, no certificate) serves it, for `nos-watchdogd --reset-admin`. It hashes, sends `Request::ResetUserPassword` to configd and revokes `admin`'s sessions. REST sessions share the IPC certificate limits (#1887).
- AAA walk (`authenticate`): a server reject from TACACS+ or RADIUS ends the walk with "invalid credentials" and never falls to the next backend. Only `Unreachable` falls through, or after `local` a name that is no local user. That case still runs `verify_password`, so it takes the same time as a wrong password.
- Login failures close the connection at `LoginPolicy.max_failures` (default 5); each costs `FAILED_LOGIN_DELAY`.
- An AAA accept allocates an ssh account only when `should_allocate` holds (passwd-safe name, no local entry).
