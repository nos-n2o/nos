# Image manifest

[`packaging/manifest.json`](../../packaging/manifest.json) says what an image must provide to run NOS. Image builders (`nos-os`) read it: it is the only source of what an image contains, nos has no `Dockerfile` (#2012).

| Key | Content |
|-----|---------|
| `binaries`, `modules` | Executables with their file capabilities and modes; the PAM and NSS shared objects |
| `group`, `users`, `own_group`, `directories` | Fixed ids, runtime and state directories |
| `entrypoint`, `login`, `external_programs` | How it starts, the SSH login path, what is not built here (`sshd`) |
| `files` | Files the image or host must provide |
| `build.musl` | How `make musl` builds what a musl image ships |
| `kernel`, `sysctls`, `host` | Required kernel version and symbols, sysctls, what a container host must grant |
| `dev` | Test-only binaries, tools and cargo features; never in a production image |

## Rules for image builders

- A user's primary group is `group`, except the users listed in `own_group`: theirs has their own name and number.
- A binary or module with `libc` is shipped only by an image of that C library.
- `nos-nscd` (musl): `/run/nscd` must exist with the owner above (a tmpfs on a read-only root: `nos-wd` cannot create it under a root-owned `/run`), and `/var/run` must resolve to `/run`.
- `/etc/machine-id` is a symlink to `/var/lib/nos/machine-id`, which `nos-watchdogd` creates once. Disk and container images alike. It must be persistent: it seeds the LACP, LLDP, STP and UDLD identity.
- `build.musl` is the whole recipe: see [musl shared build](development.md#musl-shared-build-2009) for the shared objects to ship.

## Modes

- A binary with file capabilities is `0750` `root:nos`: only group `nos` (the watchdog and the daemons) can run it. `nos` is `2755` (setgid `nos`).
- `/var/lib/nos` is `0750` `nos-wd:nos`; the watchdog resets the mode at every start.
- A container that drops all capabilities must add back `host.container_capabilities` (`SYS_CHROOT` and `SETPCAP` are for `nos-sshd`).
- A binary in `dev.binaries` is built only with the features of `dev.cargo_features`.

## Changing it

- A new daemon, capability, user, sysctl or kernel module goes in the manifest, plus compose or `tools/ci/e2e-preflight.sh` where they list it. nos-os reads the manifest: it copies it to its `image/nos-manifest.json` after review, then `packaging/nos-os.ref` is bumped.
- `cargo test -p nos-watchdog --test it image_manifest` fails when they disagree (users against the role table, compose sysctls, e2e kernel modules, `required-features`). `build.musl` is checked against the `Makefile`.
- Not checked by a test, so review by hand: `directories`, `files`, `external_programs`, `host`, `kernel.features`, `kernel.min_version`, `dev.tools`.
