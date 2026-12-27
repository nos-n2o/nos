# Backup and restore

What a router keeps, what to copy, and how to bring a router back. The commands assume the Docker setup of [Install a router](install.md).

- [What to back up](#what-to-back-up)
- [Back up](#back-up)
- [Restore](#restore)
- [Export and import](#export-and-import)
- [Replace a router](#replace-a-router)
- [Password recovery](#password-recovery)

## What to back up

The state is in the `nos-data` volume, mounted at `/var/lib/nos`. Each daemon has a directory there, mode 0700.

| File | Holds | Back up? |
|---|---|---|
| `configd/config.yaml` | The saved config: also user password hashes, the admin keystore in clear text and the ssh host key | Yes. This is the router. |
| `configd/config.yaml.bak` | The previous good save | Optional |
| `configd/config.yaml.history/*.yaml` | The last 20 replaced configs, with the same secrets. Start-up never reads them. | Optional. Treat as secret. |
| `configd/user-ids` | The `name:uid` map of ssh accounts, including RADIUS and TACACS+ users | Yes, if you use AAA. It keeps ssh uids stable. |
| `ribd/table-ids.yaml` | Routing table name to kernel table number | Cache. If missing, new numbers are allocated. |
| `interfaced/bridge-ids.yaml`, `interfaced/port-aggregate-ids.yaml` | Bridge and bond numbers | Cache. If missing, new numbers are allocated. |
| `logd/entries.jsonl` | The log | No, unless you need the history |
| `ospfd/*.boot`, `*.gr` (and `ospfv3d/`) | OSPF boot count and graceful-restart marker | No |

- Not on disk: the certificate authorities. The IPC CA and the REST CA live only in the memory of `nos-watchdogd` and are new at every start. There is no CA key or CRL to back up, and none to copy to another router. Daemon certificates renew by themselves. REST clients fetch `rest-ca.crt` again and log in again after a start.
- `/run/nos` (volume `nos-run`) holds sockets and public certificates. Do not back it up.
- `config.yaml.rejected` (same directory) is the copy of a primary file that the router refused at start (invalid or unreadable config); keep it, restore from it after fixing it (see [upgrade](upgrade.md#before-you-start) step for the BGP role change). It holds secrets too.
- `config.yaml` holds secrets. Keep the copy at mode 0600 and encrypt it.
- `commit` is not `save`. Only a saved config is in the file: run `save` first.

## Back up

Copy the file out of the running container (the volume name starts with your compose project name; `docker volume ls` shows it):

```sh
docker cp nos-watchdog:/var/lib/nos/configd/config.yaml ./config.yaml
docker cp nos-watchdog:/var/lib/nos/configd/user-ids ./user-ids
```

The copies belong to you and keep mode 0600. You can also copy the whole volume while the router is stopped.

## Restore

The router reads `configd/config.yaml` at start. To go back to a backup:

1. Stop the router: `docker compose stop watchdog`.
2. Replace the file in the volume with a root container, and give it back to `nos-configd`:

   ```sh
   docker run --rm -v <project>_nos-data:/var/lib/nos -v "$PWD":/in:ro \
     --user 0 --entrypoint sh nos:local -c \
     'cp /in/config.yaml /var/lib/nos/configd/config.yaml &&
      chown nos-configd:nos /var/lib/nos/configd/config.yaml &&
      chmod 600 /var/lib/nos/configd/config.yaml'
   ```

3. Start it: `docker compose start watchdog`. The log shows `loaded config from disk`.
4. Move the interfaces in again if the container was recreated: [Give the router interfaces](install.md#give-the-router-interfaces).

How a bad file is handled:

- A config that does not parse is not loaded. `nos-configd` loads `config.yaml.bak` instead and logs `primary config unusable, loaded backup`, then `restored primary config from backup`.
- If both are unusable the router starts with a blank config. A typo can cost you the config: keep a copy before you edit the file by hand.
- Never delete `config.yaml` to "reset" a router: a missing file means an empty default config.

## Export and import

- Over the CLI, `show config` and `show config admin` print the config with secrets as `<hidden>`.
- Over REST, `GET /v1/config` and `GET /v1/transactions/{tx}` mask secrets the same way. `PUT /v1/transactions/{tx}` with the JSON, then a commit, imports a config.
- A `<hidden>` value in an import is replaced by the stored value for the same user or key label. On a router that has no such user or label, the commit is refused. A REST export therefore restores only on the same router, or after you set every user password and admin key again.
- For a full backup use the `config.yaml` file, not REST.
- `show configuration history`, `show configuration diff` and `rollback <n>` undo recent commits. They are not a backup: the history is the last 20 commits, kept in the same volume.

## Replace a router

1. On the old router: `save`, then copy `configd/config.yaml` (and `configd/user-ids` with AAA).
2. On the new router: stop it, put the files in its volume as in [Restore](#restore), start it.
3. Check:
   - Everything that depended on a certificate is new: both CAs, daemon certificates. REST clients fetch `rest-ca.crt` and log in again.
   - Kernel table, bridge and bond numbers are allocated again. They keep the same values only if you also copy the id files.
   - Interface names in the config must exist on the new router. A missing interface stays unconfigured and the daemon waits (`interface not present in netns yet`) until it appears.
   - The ssh host key is in the config, so ssh clients see no host-key change.
4. Do not run two routers from one copy: they would have the same router IDs and addresses.

## Password recovery

There is no console login and no recovery mode: a `docker exec` as root gives no bypass, the shell still asks for a login. Root on the Docker host can reset the password of the local user `admin`, with the router running or stopped.

Read this first:

- Whoever is root on the container or can write the volume owns the router. There is no break-glass role. A reset leaves an audit line (`admin password reset audit user="admin" actor="root"`) in the log, never the password. Protect the volume and the host.
- The password comes from stdin (one line) or from a no-echo prompt asked twice on a terminal. Never type it as an argument.
- An empty password or one over 1024 bytes is refused.
- `admin` is created with role `admin` when it does not exist. Other users and the rest of the config are kept.
- A typo in the file can cost the config: copy it first.
- RADIUS and TACACS+ users recover at their server. A local user still logs in when `login-order` contains `local`: see [Users, roles and AAA](protocols/aaa.md).

### Router running

```sh
docker exec -it <router> nos-watchdogd --reset-admin
```

- Must run as root. The command talks to the running `nos-watchdogd` over a socket only the watchdog's uid and root can open (`/run/nos/admin/reset.sock`), which hands the new hash to `nos-configd`.
- The new hash is committed and saved at once. Every certificate and session of `admin` is revoked: log in again.
- A non-root user is refused with `must run as root`.

### Router stopped

```sh
docker compose stop watchdog
docker run --rm -it -v <project>_nos-data:/var/lib/nos --user 0 --entrypoint nos-configd nos:local --reset-admin
docker compose start watchdog
```

- Writes the hash into `configd/config.yaml` (and keeps the owner of the directory, so `nos-configd` can read it).
- It refuses to run when the configd socket answers: use the running form then.

### Last resort: edit the volume

Reset to `admin`/`admin`:

1. `docker compose stop watchdog`.
2. Empty the `users:` list of `configd/config.yaml`:

   ```sh
   docker run --rm -v <project>_nos-data:/var/lib/nos --user 0 --entrypoint sh nos:local -c \
     'cd /var/lib/nos/configd && cp config.yaml /var/lib/nos/config.yaml.before-reset &&
      awk "/^users:/{print \"users: []\"; skip=1; next} skip&&/^[a-z_]+:/{skip=0} !skip" config.yaml > config.new &&
      mv config.new config.yaml && chown nos-configd:nos config.yaml && chmod 600 config.yaml'
   ```

3. `docker compose start watchdog`. The log shows `no users configured, creating the default user`.
4. Log in as `admin` with password `admin`, set a real user and password, delete `admin`, `commit` and `save`: [First login](install.md#first-login). The old users are gone; the rest of the config is kept.

Or set a known password for an existing user: replace the `users:` block with the user and a clear-text `password:` (the router hashes it at start; `save` stores the hash):

```yaml
users:
- name: alice
  password: temporary-password
  role: Admin
```

Remove `config.yaml.before-reset` when you are done: it holds the old hashes.
