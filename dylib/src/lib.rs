//! `libnos_dylib.so`: the libraries the daemons share, linked once (#2009).
//!
//! Cargo cannot ask for `crate-type = ["dylib"]` on third-party crates, so this one
//! crate pulls them in and each daemon's `shared` feature links it (`make musl`).
//! Nothing here is an API: everything these crates (and theirs, `aws-lc-rs`
//! included) define is exported because it is linked into this dylib.

#[cfg(feature = "link")]
mod link {
    use anyhow as _;
    use clap as _;
    use futures as _;
    use nos_daemon as _;
    use nos_log_client as _;
    use nos_pki as _;
    use nos_proto as _;
    use rustls as _;
    use serde as _;
    use serde_json as _;
    use tokio as _;
    use tokio_rustls as _;
    use tokio_util as _;
    use tracing as _;
    use tracing_subscriber as _;
}
