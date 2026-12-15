# Install a router

This page takes you from a Linux host to a router with one BGP session. It links to the reference pages and repeats none of their option tables.

- [Support statement](#support-statement)
- [Requirements](#requirements)
- [Build and start](#build-and-start)
- [Give the router interfaces](#give-the-router-interfaces)
- [First login](#first-login)
- [First configuration](#first-configuration)
- [Enable REST and SSH](#enable-rest-and-ssh)
- [Stop, restart and where things are stored](#stop-restart-and-where-things-are-stored)

## Support statement

- NOS runs as a container, or from a disk image in a virtual machine (x86_64, virtio drivers only). There are no packages, no installer and no bare-metal hardware support.
- In both, `nos-watchdogd` starts every other daemon.
- The protocol tests (`nos-e2e`) run on the container. The disk image only gets a boot test and a smoke test (login, configuration, ssh, reboot) from nos-os.
- Upgrading: see [Upgrading a router](upgrade.md).

## Requirements

- Linux 6.3 or later on the host. The watchdog sets MDWE on itself and every daemon inherits it. It refuses to start on an older kernel.
- A container runtime with Docker Compose v2.
- Kernel modules `vrf` and `dummy` on every host. Other protocols need more modules (`bonding`, `vxlan`, `8021q`, `bridge`, ...): see [Kernel modules](e2e-phases.md#kernel-modules).
- Set the host sysctl `kernel.yama.ptrace_scope=2`. The container cannot set it. See [IPC security](architecture/ipc-security.md).
- Capabilities `NET_ADMIN`, `NET_RAW` and `NET_BIND_SERVICE`, a read-only root filesystem and two volumes (`/run/nos`, `/var/lib/nos`). The repository's `docker-compose.yml` sets all of them (it drops every other capability, as nos-os' run contract says).
- The compose file also sets `systempaths=unconfined` and `apparmor=unconfined`; `docker run` can use narrower read-only paths. Read the [security warning](protocols/system.md#security-warning) before you start.
- Check the host: `IMAGE=nos:local tools/ci/e2e-preflight.sh` prints the missing modules and capabilities.

## Build and start

- The image is the production container of [nos-os](https://github.com/nos-n2o/nos-os) (musl, no shell), tagged `nos-os:prod`. The dev image (`make docker-build`, tag `nos:local`) is for the `nos-e2e` test harness only: it has a shell, dev flags and test stubs.
- Release images are attached to the GitHub release of nos-os with the same tag as NOS (`v0.1.0` for 0.1.0), once it is published:
  - `nos-os-v0.1.0-container.tar`: check it with `sha256sum --ignore-missing -c SHA256SUMS`, then `docker load -i nos-os-v0.1.0-container.tar`.
  - `nos-os-v0.1.0.img`: a UEFI disk image for a virtual machine (x86_64, virtio drivers only, no installer). See nos-os `docs/disk.md`. The rest of this page is about the container.
- To build it yourself, use a nos-os checkout next to this one: `nos-build pull`, `nos-build nos --src <nos checkout>`, `nos-build container`, `docker load -i out/container/nos-container.tar`. Which nos-os commit: `packaging/nos-os.ref`. Details: nos-os `docs/container.md`.
- Start the router: `docker compose up -d watchdog`.
- Open a shell: `docker compose run --rm cli`.
- `docker compose down` keeps the volumes. `docker compose down -v` deletes the configuration.

## Give the router interfaces

- The router lives in its own network namespace. It sees only `eth0` of the Docker network and the links you move into it.
- NOS manages only the interfaces named in its configuration. It never creates a physical link. It leaves other links and foreign addresses alone.
- Move a NIC (or one end of a veth pair) into the container's namespace by process id. As root on the host:

  ```sh
  PID=$(docker inspect -f '{{.State.Pid}}' nos-watchdog)
  ip link set <nic> netns $PID name eth1
  ```

  - The link arrives down. NOS brings it up when the configuration names it.
  - For a veth pair: `ip link add vethA type veth peer name vethB`, then move each end into its container.
- The link is lost when the container stops: its namespace is destroyed. A veth pair is deleted with it. A physical NIC returns to the host. After every `docker compose restart watchdog` or `start`, run the `ip link set` line again with the new `PID`. NOS finds the link and applies the saved configuration by itself.
- `network_mode: host` is not supported. NOS would enslave host NICs to VRFs, and Docker refuses the `net.*` sysctls of the compose file in the host namespace.
- This page was checked with a veth pair. A physical NIC was not tested.

## First login

The first boot creates the user `admin` with password `admin`. Replace it at once:

```sh
docker compose run --rm cli
```

```
login: admin
password:
nos> configure users
nos(users)> set user alice password <your-password>
nos(users)> delete user admin
nos(users)> commit
nos> save
```

Log in again as `alice`. Roles and RADIUS/TACACS+: [Users, roles and AAA](protocols/aaa.md). If you lose the password: [Password recovery](backup-restore.md#password-recovery).

## First configuration

This gives `eth1` an address in routing table `rt1` and one eBGP peer. Router-b mirrors it (AS 65002, router ID 2.2.2.2, remote AS 65001, address 10.77.0.2/24, peer 10.77.0.1).

```
nos> configure first
nos(first)> set interface eth1.0 address 10.77.0.1/24
nos(first)> set interface eth1.0 routing-table rt1
nos(first)> edit bgp instance r1
nos(first/bgp-instance:r1)> set asn 65001
nos(first/bgp-instance:r1)> set router-id 1.1.1.1
nos(first/bgp-instance:r1)> edit peer-group pg1
nos(first/bgp-instance:r1/peer-group:pg1)> set remote-as 65002
nos(first/bgp-instance:r1/peer-group:pg1)> set address-family ipv4
nos(first/bgp-instance:r1/peer-group:pg1)> set import-policy accept-all
nos(first/bgp-instance:r1/peer-group:pg1)> set export-policy accept-all
nos(first/bgp-instance:r1/peer-group:pg1)> up
nos(first/bgp-instance:r1)> set peer 10.77.0.2 peer-group pg1
nos(first/bgp-instance:r1)> top
nos(first)> set routing-table rt1 bgp-instance r1
nos(first)> commit
nos> save
```

- A router with no `import-policy` and `export-policy` accepts and sends no routes. See [BGP](protocols/bgp.md#bringing-up-a-session).
- `commit` makes the change live. `save` writes it to disk. Without `save` a restart loses it.

Check the result:

```
nos> show interface brief
Interface  Admin  Oper       Speed   MTU  VRF  Member  Addresses
---------  -----  ----  ----------  ----  ---  ------  ------------
eth1       up     up    10000 Mb/s  1500  rt1  -       10.77.0.1/24
nos> show route rt1
routing-table rt1 (vrf vrf100, kernel table 100)   Codes: * selected, > in FIB
10.77.0.0/24
  *  via 10.77.0.1 dev eth1 [connected/0], 00:01:13
nos> show bgp summary
bgp instance r1, router-id 1.1.1.1, AS 65001
Neighbor   AS     Remote-Id  State        Status  Up/Down   Hold  Keepalive  Peer-group  v4  v6  evpn  MsgRcvd  MsgSent
---------  -----  ---------  -----------  ------  -------  -----  ---------  ----------  --  --  ----  -------  -------
10.77.0.2  65002  2.2.2.2    Established  None        22s  1m30s        30s  pg1          0   0     0        3        3
```

The same steps work over REST: see [The REST API](api.md) and [CLI and API mapping](cli-api-mapping.md).

## Enable REST and SSH

- REST: `set routing-table <table> rest-api address <ip>`. Copy the CA once: `docker cp nos-watchdog:/run/nos/pki/rest-ca.crt .`. The CA is new at every router start, so copy it again after a restart. See [The REST API](protocols/system.md#the-rest-api).
- SSH: `set routing-table <table> ssh-server address <ip> [port <n>]`. See [SSH access](ssh-access.md).

## Stop, restart and where things are stored

- `docker compose stop watchdog` stops the router. The grace period is 15 s.
- `docker compose restart watchdog` restarts it. The saved configuration comes back. Move the interfaces in again.
- The state is in the `nos-data` volume (`/var/lib/nos`):
  - `configd/config.yaml`: the saved configuration, with the user hashes and secrets.
  - `logd/entries.jsonl`: the log, the last 10,000 entries.
- `/run/nos` holds sockets and the CA certificates. It needs no backup.
- Read the log with `show log`. More: [Operations runbook](operations.md), [Backup and restore](backup-restore.md), [Known limitations](limitations.md).
