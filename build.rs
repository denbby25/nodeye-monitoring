use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let proto = PathBuf::from("proto");
    println!("cargo:rerun-if-changed={}", proto.display());
    let mut prost = prost_build::Config::new();
    prost.protoc_executable(protoc_bin_vendored::protoc_bin_path()?);
    tonic_prost_build::configure().compile_with_config(
        prost,
        &[proto.join("nodeye/agent/v1/agent.proto")],
        &[proto, protoc_bin_vendored::include_path()?],
    )?;
    Ok(())
}
