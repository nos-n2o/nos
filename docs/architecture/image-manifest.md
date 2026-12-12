# Image manifest

[`packaging/manifest.json`](../../packaging/manifest.json) says what an image must provide to run NOS. Image builders (`nos-os`) read it instead of copying the `Dockerfile` by hand.

| Key | Content |
|-----|---------|
| `binaries`, `modules` | Executables with their file capabilities and modes; the PAM and NSS shared objects |
| `group`, `users`, `directories` | Fixed ids, runtime and state directories |
| `entrypoint`, `login`, `external_programs` | How it starts, the SSH login path, what is not built here (`sshd`) |
| `files` | Files the image or host must provide |
| `kernel`, `sysctls`, `host` | Required kernel version and symbols, sysctls, what a container host must grant |
| `dev` | Test-only binaries, tools and cargo features; never in a production image |

## Changing it

- A binary in `dev.binaries` is built only with the features of `dev.cargo_features`.
- A new daemon, capability, user, sysctl or kernel module goes in the `Dockerfile` (or compose, or `tools/ci/e2e-preflight.sh`) **and** the manifest.
- `cargo test -p nos-watchdog --test it image_manifest` fails when they disagree.
- Not checked by a test, so review by hand: `directories`, `files`, `external_programs`, `host`, `kernel.features`, `kernel.min_version`, `dev.tools`.
