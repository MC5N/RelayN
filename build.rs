fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        println!("cargo:rerun-if-changed=src/icons/relayn.rc");
        println!("cargo:rerun-if-changed=src/icons/relayn.ico");
        embed_resource::compile_for(
            "src/icons/relayn.rc",
            &["relay"],
            embed_resource::ParamsIncludeDirs(["src/icons"]),
        )
        .manifest_required()
        .expect("failed to embed the RelayN application icon");
    }
}
