//! Records the build time (`nos_daemon::clock::BUILD_UNIX`): a certificate's
//! `notBefore` is skipped only while the clock is before it (a router with no
//! NTP boots at 1970). `SOURCE_DATE_EPOCH` overrides the clock so image builds
//! are reproducible.

fn main() {
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");
    let secs = match std::env::var("SOURCE_DATE_EPOCH") {
        Ok(v) => v
            .parse()
            .expect("SOURCE_DATE_EPOCH must be seconds since 1970"),
        Err(_) => std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs()),
    };
    println!("cargo:rustc-env=NOS_BUILD_UNIX={secs}");
    println!("cargo:rerun-if-changed=build.rs");
}
