fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        println!("cargo:rerun-if-changed=src/icons/relayn.rc");
        println!("cargo:rerun-if-changed=src/icons/relayn.ico");
        let version = env!("CARGO_PKG_VERSION");
        let developer = env!("CARGO_PKG_AUTHORS");
        let resource =
            std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("relayn.rc");
        std::fs::write(&resource, format!(
            "#define APP_VERSION \"{version}\"\n#define APP_VERSION_NUM {},0\n#define APP_DEVELOPER \"{developer}\"\n{}",
            version.replace('.', ","),
            include_str!("src/icons/relayn.rc"),
        )).expect("failed to prepare the RelayN version resource");
        embed_resource::compile_for(
            resource,
            &["relay", "relay-service", "relay-tunnel"],
            embed_resource::ParamsIncludeDirs(["src/icons"]),
        )
        .manifest_required()
        .expect("failed to embed the RelayN application resources");
    }
}
