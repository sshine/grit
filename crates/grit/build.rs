use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?).join("../..");
    let proto_root = root.join("proto").canonicalize()?;
    let files = [
        proto_root.join("enroute/common/v1alpha1/common.proto"),
        proto_root.join("enroute/api/v1alpha1/repository.proto"),
        proto_root.join("enroute/api/v1alpha1/ref.proto"),
        proto_root.join("enroute/api/v1alpha1/object.proto"),
        proto_root.join("enroute/api/v1alpha1/commit.proto"),
        proto_root.join("enroute/hook/v1alpha1/hook.proto"),
    ];

    println!("cargo:rerun-if-changed={}", proto_root.display());
    let descriptors = protox::compile(&files, [&proto_root])?;
    tonic_prost_build::configure()
        .build_client(true)
        .build_server(false)
        .compile_fds(descriptors)?;
    Ok(())
}
