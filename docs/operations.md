# Operations runbook

What to do when a router misbehaves. Commands first, then what the output means. All commands work in the `nos` shell; the REST path of each is in [CLI and API mapping](cli-api-mapping.md).

- [Processes and restarts](#processes-and-restarts)
- [A daemon restarts in a loop](#a-daemon-restarts-in-a-loop)
- [Logs](#logs)
- [A commit was refused](#a-commit-was-refused)
- [Symptoms and first commands](#symptoms-and-first-commands)
- [What to collect for a bug report](#what-to-collect-for-a-bug-report)
- [Certificates](#certificates)

## Processes and restarts

A router is one container. `nos-watchdogd` starts and supervises every other process.

| Kind | Processes |
|---|---|
| One fixed process | `nos-configd`, `nos-interfaced`, `nos-logd`, `nos-lacpd`, `nos-lldpd`, `nos-stpd`, `nos-radvd`, `nos-bfdd`, `nos-acld`, `nos-probed`, `nos-relayd`, `nos-dhcpcd` |
| One per object in the config | `nos-bgpd[<instance>]`, `nos-ribd[<table>]`, `nos-ospfd[<instance>]`, `nos-ospfv3d[<instance>]`, `nos-isisd[<instance>]`, `nos-fdbd[<domain>]` |
| One per routing table, if enabled | `nos-restd[<table>]` (`rest-api`), `nos-sshd[<table>]` (`ssh-server`) |

- A crashed process restarts after 1 s. The delay doubles up to 30 s while it keeps failing. The other processes keep running.
- BGP graceful restart and OSPF Grace-LSAs keep forwarding while a daemon restarts, if you configured them.
- `nos-ribd` keeps the kernel routes it already installed during its first moments after a start. The log says `startup hold: keeping existing kernel routes`, then `startup hold released`. It is a fixed startup behaviour, not an option.
- Detail: [supervision](architecture/supervision.md).

## A daemon restarts in a loop

- There is no `show processes` command. Use the log and the container log.
- First commands:
  - `show log nos-watchdogd level warn`
  - `docker logs <router>`, from the host
- Lines the watchdog writes:

  | Line | Meaning |
  |---|---|
  | `spawned process=<name> pid=..` | Started |
  | `exited process=<name> status=..` | It died. `status=signal: 9 (SIGKILL)` is a kill. A `hint` explains a seccomp `SIGSYS` kill. |
  | `heartbeat missed, killing the hung process` | A daemon sent no heartbeat for more than 20 s after its first one |
  | `restarting after backoff delay_secs=..` | Waiting before the next start |
  | `crash loop consecutive_crashes=..` | Logged at 5 crashes, then every 10th |

- On the lab host, `show log` carries the warn lines (`exited`, `heartbeat missed`, `crash loop`). The info lines (`spawned`, `restarting after backoff`) were seen only in `docker logs`.
- A panic prints `panic at <file:line>` in the daemon's log.
- The shell refuses to start when the login service is down. Then only `docker logs` helps.

## Logs

- `show log [<source>] [last <n>] [level <l>] [--follow] [match <text>]`. Default: the last 200 entries. A source with an instance is written `nos-bgpd[r1]`. REST: `GET /v1/logs`, `GET /v1/logs/follow`.
- `nos-logd` keeps 10,000 entries (`--logd-arg=--capacity=<n>`), on disk in `entries.jsonl`, so they survive a restart. When full, it drops the oldest. A reply is at most 16 MiB; one entry is cut at 64 KiB. Entries sent in the last moments of a shutdown can be lost.
- The router logs at a very verbose level by default. Use `level info` or `level warn` to cut the noise.
- Syslog export: [Sending logs to a syslog collector](protocols/system.md#sending-logs-to-a-syslog-collector). Errors on the syslog side go to `docker logs`, not to `show log`.

## A commit was refused

```
nos(bad)> commit
error: nos-configd reported an error: validation failed:
routing_tables[1].bgp_instance: referenced bgp instance does not exist
 (transaction left open — fix and retry)
```

- The text names the field path and the rule. The transaction stays open (REST: `422`).
- `diff` shows what the transaction changes. Fix it and `commit` again, or `discard`.
- `commit confirmed [<minutes>]` (default 10, 30 s to 24 h) rolls back by itself unless you run `commit confirm`. `commit cancel` rolls back now. A pending timer is lost when `nos-configd` restarts.
- `show configuration history` lists the last 20 replaced configs. `show configuration diff <n> [<m>]` compares. `rollback <n>` (admin only) restores one. A rollback that leaves no user is refused.
- `commit` does not save. `save` does (REST `POST /v1/config/save`).
- Locked out? [Password recovery](backup-restore.md#password-recovery).

## Symptoms and first commands

BGP session not Established:

- `show bgp summary`, `show bgp neighbor <ip>`, `show log nos-bgpd[<instance>] last 50`.
- [BGP](protocols/bgp.md) lists the log lines.

OSPF neighbor not Full:

- `show ospf neigh`, `show ospf interface`, `show log nos-ospfd[<instance>]`. OSPFv3: `ospfv3` in each command, `nos-ospfv3d`.
- [OSPF](protocols/ospf.md) and [OSPFv3](protocols/ospfv3.md).

Route in the RIB but not in the kernel:

- `show route <table> <address>` (`*` is best, `>` is in the FIB), `show interface brief` (VRF and link state), `show log nos-ribd[<table>]`.

MAC not learned over EVPN:

- `show fdb <domain> mac <mac>`, `show bgp neighbor`, `show log nos-fdbd[<domain>]`.
- [EVPN/VXLAN](protocols/evpn-vxlan.md).

LAG member not active:

- `show lacp <name> detail`, `show port-aggregate`, `show lldp neighbors interface <if>`.
- [Port aggregation and LACP](protocols/port-aggregation-lacp.md).

BFD session Down:

- `show bfd sessions <peer> detail`, `show log nos-bfdd`.
- A multihop session accepts any TTL unless `max-hops` or `minimum-ttl` is set; a single-hop session needs TTL 255. See [BFD](protocols/bfd.md).

ACL does not filter, or too much: [Access lists: Troubleshooting](protocols/acl.md#troubleshooting).

Login fails: [Users, roles and AAA: Troubleshooting](protocols/aaa.md#troubleshooting).

## What to collect for a bug report

There is no `show tech-support`. Collect:

- `show version`
- `show config` and `show configuration history`
- `show log last 500 level info`, and the log of the daemon in trouble
- `show interface`, `show route`, and the `show` command of the symptom
- `docker logs <router>`
- the time of the event

`show config` hides password hashes and keys. Check addresses and names before you share it.

On a lab host, `make e2e-preflight` checks the kernel modules and capabilities when `nos-e2e up` says "REST API never came up".

For what to keep as a backup: [What to back up](backup-restore.md#what-to-back-up).

## Certificates

- Certificates between daemons last 24 h and rotate every 8 h, by themselves. You do nothing.
- The internal CA lives in the memory of `nos-watchdogd`. It is new at every router start. After a restart, REST clients fetch `rest-ca.crt` again (`/run/nos/pki/rest-ca.crt`) and log in again.
- A REST user certificate lasts 8 h. Renew it with `POST /v1/renew` at about half its life.
- Deleting a user locks its certificates out at once.
- Failure signs in the log: `certificate refused, limit reached` (the per-user certificate limit); `identity pipe broke` (the daemon exits and the watchdog restarts it).
