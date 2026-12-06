//! Records the build time: `fetch.rs` skips a certificate's `notBefore` only
//! while the clock is before it (a router with no NTP boots at 1970).

fn main() {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    println!("cargo:rustc-env=NOS_BUILD_UNIX={secs}");
    println!("cargo:rerun-if-changed=build.rs");
}
