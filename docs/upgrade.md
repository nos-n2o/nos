# Upgrading a router

An upgrade replaces the container image and keeps the data volume. There is no in-place upgrade and no migration tool yet.

- 0.1.0 is the first release. Upgrading from a build of `master` made before it is not supported.
- The disk image has no upgrade procedure: writing a new image to the disk replaces its data partition.

- [Before you start](#before-you-start)
- [Upgrade](#upgrade)
- [Roll back](#roll-back)
- [Compatibility](#compatibility)
- [Not supported](#not-supported)

## Before you start

- Read [`CHANGELOG.md`](../CHANGELOG.md), especially "Upgrade notes".
- `save` the running configuration. Commit alone does not save it.
- Copy `/var/lib/nos/configd/config.yaml` out of the `nos-data` volume. There is no automatic backup. See [Backup and restore](backup-restore.md#what-to-back-up).
- Run `show config` before and after the upgrade and compare.

## Upgrade

- Stop the router: `docker compose stop watchdog`. The grace period is 15 s; the watchdog stops every daemon in order.
- Get the new image, from the release or your own build (see [Install](install.md#build-and-start)), and load it; it keeps the tag `nos-os:prod`.
- Start it on the same volumes: `docker compose up -d watchdog`. Do not use `down -v`: it deletes the config volume.
- Log in and check `show version`, `show log nos-configd`, then the protocol state (`show bgp summary`).
- Routes and sessions drop while the container is stopped. There is no rolling upgrade (ISSU).
- After a new start the internal certificate authority is new. REST clients fetch `rest-ca.crt` again and log in again.

## Roll back

- Stop the router, start the old image on the same volume.
- If the new image saved a config that the old one cannot read, stop the router, put your copy of `config.yaml` back in the volume (see [Backup and restore](backup-restore.md#restore)) and start the old image.

## Compatibility

- Saved configuration: best effort, no guarantee.
  - A new field has a default (`#[serde(default)]`), so a config saved by an older build normally loads.
  - A renamed, removed or re-typed field is not migrated. It can make the saved file unreadable. A router that cannot read the primary file tries `config.yaml.bak`, then starts blank. See [Backup and restore](backup-restore.md#restore).
  - The revision date in the YANG model is the date of the generated model. It does not version the saved config.
- IPC between daemons: same version only. All daemons come from one image, so an upgrade replaces them together.
- Protocol wire formats: routers of different builds can peer only when the "Upgrade notes" of the changelog say so.

## Not supported

- Rolling upgrade and in-service upgrade (non-goal, tracked in #1756).
- A schema version, a migration chain, a refusal of a newer config and a bare-metal image are planned (#1756). That work rewrites the "Compatibility" section.
