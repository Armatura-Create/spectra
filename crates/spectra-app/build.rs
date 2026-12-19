//! On Windows: embeds the `requireAdministrator` manifest (D11) and the UI built
//! from `ui/` (`npm --prefix ui run build` first). Elsewhere nothing to do.

fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let index = std::path::Path::new("../../ui/dist/index.html");
    println!("cargo:rerun-if-changed=../../ui/dist");
    if !index.exists() {
        panic!(
            "ui/dist is missing: run `npm --prefix ui ci` and `npm --prefix ui run build` first"
        );
    }
    let windows = tauri_build::WindowsAttributes::new().app_manifest(include_str!("app.manifest"));
    if let Err(e) =
        tauri_build::try_build(tauri_build::Attributes::new().windows_attributes(windows))
    {
        panic!("tauri-build: {e:#}");
    }
}
