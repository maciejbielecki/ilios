//! Compiles `proto/ilios/agent/v1/agent.proto` with `protox` (a pure-Rust
//! protobuf compiler), so building ILIOS never requires `protoc`.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let proto_root = "proto";
    let files = ["proto/ilios/agent/v1/agent.proto"];
    for f in files {
        println!("cargo:rerun-if-changed={f}");
    }
    let fds = protox::compile(files, [proto_root])?;
    tonic_prost_build::configure().build_client(true).build_server(true).compile_fds(fds)?;
    Ok(())
}
