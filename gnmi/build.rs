//! Compiles the vendored gNMI protos with `protox` (pure Rust: no `protoc`
//! binary, no external command, #228). Generated code stays in `OUT_DIR`.

fn main() {
    println!("cargo:rerun-if-changed=proto");
    let fds = protox::compile(["gnmi.proto"], ["proto"]).expect("gnmi.proto compiles");
    tonic_prost_build::configure()
        .build_client(true)
        .build_server(true)
        .compile_fds(fds)
        .expect("gnmi codegen");
}
