use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let proto = PathBuf::from("proto");
    println!("cargo:rerun-if-changed={}", proto.display());
    let mut prost = prost_build::Config::new();
    prost.protoc_executable(protoc_bin_vendored::protoc_bin_path()?);
    prost.type_attribute(
        ".nodeye.agent.v1.NetworkConnection",
        "#[derive(serde::Serialize)]",
    );
    prost.type_attribute(
        ".nodeye.agent.v1.ConnectionObservation",
        "#[derive(serde::Serialize)]",
    );
    prost.field_attribute(
        ".nodeye.agent.v1.NetworkConnection.history",
        "#[serde(skip_serializing_if = \"Vec::is_empty\")]",
    );
    prost.skip_debug([".nodeye.agent.v1.RegistryCredential"]);
    prost.enum_attribute(
        ".nodeye.agent.v1.MetricHistorySeries",
        "#[derive(serde::Deserialize)] #[serde(rename_all = \"snake_case\")]",
    );
    tonic_prost_build::configure().compile_with_config(
        prost,
        &[proto.join("nodeye/agent/v1/agent.proto")],
        &[proto, protoc_bin_vendored::include_path()?],
    )?;
    Ok(())
}
