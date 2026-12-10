# CI's pinned toolchain as an image, so `make` on a host without it (no rustup, an older
# distro rustc) runs the exact rustc/clippy/nightly CI runs (#180). Built and tagged by
# `make ci-image` from rust-toolchain.toml and ci.yml's MIRI_TOOLCHAIN; never pushed.
ARG RUST_TOOLCHAIN
FROM rust:${RUST_TOOLCHAIN}-trixie
ARG MIRI_TOOLCHAIN
ARG MBX_VERSION
ARG MBX_SHA256
# mold: .cargo/config.toml's linker wrapper uses it (#1989).
# nos-pam (#996) links -lpam; nos-e2e's ssh2 (#1250) needs libssl-dev + pkg-config.
RUN apt-get update && apt-get install -y --no-install-recommends libpam0g-dev libssl-dev pkg-config mold \
 && rm -rf /var/lib/apt/lists/*
RUN rustup component add clippy rustfmt llvm-tools-preview \
 && rustup toolchain install "${MIRI_TOOLCHAIN}" --profile minimal --component miri,rust-src \
 && cargo install --locked cargo-nextest cargo-llvm-cov cargo-deny cargo-audit \
 && rm -rf /usr/local/cargo/registry /usr/local/cargo/git \
 && chmod -R a+rwX /usr/local/rustup /usr/local/cargo
# mbx (#1992): the build cache `make` runs cargo through; the static musl release, digest pinned
# in tools/ci/mbx-version.txt (the same file ci.yml's action reads). Last, so a bump keeps the layers above.
RUN curl -fsSL -o /tmp/mbx.tgz "https://github.com/jdx/mr-boxington/releases/download/v${MBX_VERSION}/mbx-x86_64-unknown-linux-musl.tar.gz" \
 && echo "${MBX_SHA256}  /tmp/mbx.tgz" | sha256sum --check - \
 && tar -xzf /tmp/mbx.tgz -C /usr/local/bin mbx && rm /tmp/mbx.tgz
