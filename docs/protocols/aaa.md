# Users, roles and AAA

NOS checks every login against its local users, a RADIUS server or a TACACS+ server, in the order you choose. This page covers local users and roles, login lockout, the RADIUS and TACACS+ client, accounting, and the ssh accounts of external users.

- [What AAA does here](#what-aaa-does-here)
- [Local users and roles](#local-users-and-roles)
- [Login lockout](#login-lockout)
- [The admin keystore](#the-admin-keystore)
- [RADIUS](#radius)
- [TACACS+](#tacacs)
- [Login order](#login-order)
- [Accounting](#accounting)
- [External users and ssh](#external-users-and-ssh)
- [SSH and REST login](#ssh-and-rest-login)
- [Troubleshooting](#troubleshooting)
- [Limits](#limits)
- [Configuration reference](#configuration-reference)

## What AAA does here

- **Authentication** says who the user is: a password checked locally, by RADIUS or by TACACS+.
- **Role** says what the user may do: `admin`, `operator` or `read-only`. A RADIUS or TACACS+ server sends the role with its accept.
- **Accounting** says what the user did: login and logout records, and one record per config change. It is off by default.
- Authorization per command is not built. A role is the only access control (decision recorded in [`architecture/auth.md`](../architecture/auth.md)).

## Local users and roles

- First boot creates one user, `admin`, with password `admin`. Replace it before the router is reachable by others.
- Create a user and set its password in clear text; the router stores only an argon2id hash:
  - `set user alice password <clear>`
  - `set user alice role admin|operator|read-only`
- Roles:
  - `admin` is the default. It is also the role of users saved before roles existed. It may do everything.
  - `operator` and `read-only` read the config with every secret shown as `<hidden>`. They may open and discard transactions and change their own password (`set user <self> password ...`).
  - Any other edit, a `commit` of other changes, `save` and `rollback` by these roles give `forbidden: role ... may not do that` (REST `403`).
  - `operator` and `read-only` differ in one thing: a `read-only` user may not use [`ping`, `traceroute` or `mtr`](ping.md). Other operational commands such as `clear ...` are not gated by role.
- A commit that leaves no `admin` is refused. A commit that removes the last user is refused.
- A change of a user's role or password revokes that user's certificates. The user logs in again. Deleting a user locks its certificates out at once.
- A role change applies on the next command. No restart is needed.

## Login lockout

- `set login-policy max-failures <1-100>` (default 5).
- `set login-policy lockout-window-secs <1-86400>` (default 60).
- REST login: after `max-failures` failures for one user from one source address inside the window, `POST /v1/login` gives `429` with `Retry-After`, even for a right password. A source address with 20 failures in the window gets `429` for any user.
- Shell and ssh ticket logins use `max-failures` only. The connection is dropped after that many failures. `lockout-window-secs` is REST only.
- A commit applies the policy live. The log line is `login policy applied`; a lockout logs `login lockout started`.
- Certificates already issued keep working during a lockout.

## The admin keystore

RADIUS and TACACS+ servers name their shared secret by a label. Create the label first:

```
set admin key radius-1 secret <shared-secret>
set admin key tacacs-1 secret <shared-key>
```

- The secret is 1 to 80 bytes and is write-only: `show config` and REST show `<hidden>`.
- A server that names an unknown or empty label is refused at commit.

## RADIUS

```
set aaa radius-server rad1 address 192.0.2.10
set aaa radius-server rad1 secret-ref radius-1
set aaa radius-server rad1 routing-table mgmt
set aaa role-attribute filter-id
set aaa login-order radius local
commit
```

- `address` must be a unicast IP address. There is no resolver.
- `port` (default 1812), `accounting-port` (default 1813), `timeout-secs` (1 to 30, default 3), `retries` (0 to 10, default 2).
- `routing-table` sends from inside that VRF. The default is the default network namespace.
- `require-message-authenticator` (default `true`): NOS drops an Access-Accept, Access-Reject or Access-Challenge that has no Message-Authenticator (BlastRADIUS, CVE-2024-3596). The server then counts as silent. Every Access-Request carries the Message-Authenticator as its first attribute. Set `false` only for an old server that cannot send it: `set aaa radius-server rad1 require-message-authenticator false`. A reply with a wrong Message-Authenticator is always ignored. Accounting is not affected (RFC 2866 has none).
- Servers are tried in list order. A silent server hands over to the next after `timeout-secs` times `retries + 1`.
- Keep servers times timeout times (retries + 1) under 20 s. This is the REST call limit; a longer chain gives a REST login error.
- The role comes from the reply attribute that `role-attribute` names: `filter-id` (default), `class` or `reply-message`. The text must be `admin`, `operator` or `read-only`. Any other text gives `read-only`.
- A RADIUS user with no local entry gets a certificate that carries the role. A role change on the server applies at the next password login. A renewal keeps the old role.
- Over REST, `POST /v1/login` follows `login-order`. A RADIUS reject is a `401` with no fallback to the local user. A commit is logged with the user name and role. See [the REST API](../api.md#getting-a-client-certificate).

## TACACS+

```
set aaa tacacs-server tac1 address 192.0.2.20
set aaa tacacs-server tac1 key-ref tacacs-1
set aaa tacacs-server tac1 authentication pap
set aaa login-order tacacs local
commit
```

- `port` (default 49), `timeout-secs` (1 to 30, default 5), `routing-table` as for RADIUS.
- `authentication pap` (default) sends the password in one packet. `ascii` answers the server's prompts.
- `single-connect true` keeps one TCP connection per server and VRF when the server agrees (default off).
- A login is one authentication session and one authorization session for `service=nos protocol=login`.
- The role is the `role` argument of the authorization reply: `admin`, `operator` or `read-only`. A missing or unknown value gives `read-only`.
- Authorization per command is not built.

## Login order

- `set aaa login-order local|radius|tacacs ...` lists the backends in order. Empty means `local` only. A backend can appear once. `radius` needs a `radius-server`; `tacacs` needs a `tacacs-server`.
- A reject ends the login. The next backend is tried only when no server answered.
- After `local`, the next backend is tried only for a name that is not a local user. A local user is always decided locally.

Example with `login-order radius local`:

| Case | Result |
|---|---|
| RADIUS accepts | Login with the role from the reply |
| RADIUS rejects | Login fails; `local` is not tried |
| No RADIUS server answers, name is a local user | Local password is checked |
| No RADIUS server answers, name is unknown | Login fails |

## Accounting

`set aaa accounting true` (default off) sends records to every RADIUS and TACACS+ server.

| When | RADIUS | TACACS+ |
|---|---|---|
| A login is accepted (shell, REST, redeemed ssh ticket) | Start | START |
| The session ends (up to 5 s late) | Stop | STOP with the elapsed time |
| A config commit | Start then Stop, `commit:<transaction>` | STOP, `commit:<transaction>` |
| `save`, `rollback`, `commit confirm`, `commit cancel` | not sent | STOP with the command |
| A `show` or operational line in the shell | not sent | STOP, `cmd:<line>` |

- A rejected login sends nothing.
- The queue holds 256 records and drops the oldest. A dead server never delays a login or a commit.
- Wire attributes are in [`architecture/auth.md`](../architecture/auth.md).

## External users and ssh

- An external user is a name that RADIUS or TACACS+ accepted and that has no local entry.
- Its ssh account is allocated at its first accepted login (log line `external user allocated`). The uid is in 20000 to 59999 and is never reused.
- `show aaa users` lists them with their uid. `allocate aaa user <name>` allocates one by hand. `clear aaa user <name>` removes the entry and ends its tickets; the uid stays reserved. These commands are for `admin` only.
- An unallocated name fails over ssh. Log in once with `nos` or REST, or run `allocate aaa user <name>`.

## SSH and REST login

- ssh accepts passwords only (keyboard-interactive through `pam_nos`). Public keys are off. `ssh host command` is refused. See [SSH access](../ssh-access.md).
- REST needs a client certificate on every route except `POST /v1/login`, which trades a password for one. See [the REST API](../api.md#getting-a-client-certificate).

## Troubleshooting

Read the log with `show log nos-watchdogd` (the login broker logs there).

| Symptom | Log line |
|---|---|
| Login accepted by a server | `login accepted by radius` or `login accepted by tacacs`, with `user` and `role` |
| Login rejected by a server | `radius login rejected` or `tacacs login rejected`, with `user` |
| All servers silent | `no radius server answered` or `no tacacs server answered` |
| Too many failures | `login lockout started` (REST) |
| Too many logins at once | `login busy`; this is neither a failure nor a lockout |
| ssh account missing | `external user not allocated` |
| Lockout setting changed | `login policy applied` |

## Limits

- RADIUS and TACACS+ bodies use MD5-based obfuscation by protocol. Use a trusted management network.
- RadSec (RFC 6614) and TACACS+ over TLS are not built.
- Per-command authorization is not built. By design.
- `lockout-window-secs` applies to REST only.
- 4 RADIUS or TACACS+ exchanges run at once. A fifth login waits 5 s, then fails with `login busy`.
- Open conformance issues of the same area: #1860, #1826, #1825, #1828, #1829, #1842, #1849, #1852. The page [Known limitations](../limitations.md) links the list.

## Configuration reference

Paths are CLI words; the REST path is the same words after `/v1/transactions/{tx}/` (see [CLI and API mapping](../cli-api-mapping.md)).

| CLI path | Type | Default and range |
|---|---|---|
| `user <name>` | key | 1 to 64 characters |
| `user <name> password` | text | stored as an argon2id hash |
| `user <name> role` | `admin`, `operator`, `read-only` | `admin` |
| `login-policy max-failures` | number | 5; 1 to 100 |
| `login-policy lockout-window-secs` | number | 60; 1 to 86400 |
| `admin key <label> secret` | text | 1 to 80 bytes, write-only |
| `aaa login-order` | list of `local`, `radius`, `tacacs` | empty means `local` |
| `aaa accounting` | boolean | false |
| `aaa role-attribute` | `filter-id`, `class`, `reply-message` | `filter-id` |
| `aaa radius-server <name> address` | IP | unicast, required |
| `aaa radius-server <name> secret-ref` | label | required |
| `aaa radius-server <name> port` | number | 1812; 1 to 65535 |
| `aaa radius-server <name> accounting-port` | number | 1813; 1 to 65535 |
| `aaa radius-server <name> routing-table` | name | default network namespace |
| `aaa radius-server <name> timeout-secs` | number | 3; 1 to 30 |
| `aaa radius-server <name> retries` | number | 2; 0 to 10 |
| `aaa tacacs-server <name> address` | IP | unicast, required |
| `aaa tacacs-server <name> key-ref` | label | required |
| `aaa tacacs-server <name> port` | number | 49; 1 to 65535 |
| `aaa tacacs-server <name> routing-table` | name | default network namespace |
| `aaa tacacs-server <name> timeout-secs` | number | 5; 1 to 30 |
| `aaa tacacs-server <name> authentication` | `pap`, `ascii` | `pap` |
| `aaa tacacs-server <name> single-connect` | boolean | false |

The complete list of CLI commands is in [generated/cli-commands.md](../generated/cli-commands.md).
