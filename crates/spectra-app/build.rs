//! On Windows: the application manifest and the UI built from `ui/`
//! (`npm --prefix ui run build` first). Elsewhere nothing to do.
//!
//! tauri-build links its resources into every target, test harnesses included.
//! Its manifest is therefore left out: the linker embeds `app.manifest` into all
//! executables and gives the app alone `requireAdministrator` (D11), so tests
//! run without UAC.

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
    let windows = tauri_build::WindowsAttributes::new_without_app_manifest();
    if let Err(e) =
        tauri_build::try_build(tauri_build::Attributes::new().windows_attributes(windows))
    {
        panic!("tauri-build: {e:#}");
    }

    let Ok(dir) = std::env::var("CARGO_MANIFEST_DIR") else {
        panic!("CARGO_MANIFEST_DIR is not set");
    };
    let manifest = std::path::Path::new(&dir).join("app.manifest");
    println!("cargo:rerun-if-changed=app.manifest");
    println!("cargo:rustc-link-arg=/MANIFEST:EMBED");
    println!("cargo:rustc-link-arg=/MANIFESTINPUT:{}", manifest.display());
    println!("cargo:rustc-link-arg-bins=/MANIFESTUAC:level='requireAdministrator'");
}
