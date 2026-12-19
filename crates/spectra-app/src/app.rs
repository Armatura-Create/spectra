//! The window shell (DESIGN §5 `spectra-app`): WebView2 folder, the window, IPC,
//! and handing the model to the UI. Business logic stays in `flow`.

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use spectra_collect::win::shell;
use spectra_core::{ApiClient, ClientConfig};
use spectra_protocol::common::ClientInfo;
use tauri::webview::{NewWindowResponse, PermissionKind, PermissionResponse};
use tauri::{AppHandle, Emitter, Manager, WebviewUrl, WebviewWindowBuilder, WindowEvent};

use crate::flow::Flow;
use crate::model::CLOSE_AFTER_SECS;
use crate::{ipc, webview_dir};

/// Microsoft's Evergreen WebView2 Runtime download page.
const WEBVIEW2_URL: &str = "https://go.microsoft.com/fwlink/p/?LinkId=2124703";

/// wry's own defaults (Tauri drops them once browser arguments are given).
const BROWSER_ARGS: &str = "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection";

fn fatal(text: &str) {
    shell::error_box("SPECTRA", text);
}

fn api_client() -> Result<ApiClient, String> {
    // Development builds only (NFR-08): the mock server's CA from SPECTRA_DEV_CA,
    // or `mock-ca.pem` next to the exe (a UAC-elevated process does not inherit
    // the terminal's environment).
    #[cfg(feature = "dev-ca")]
    let config = ClientConfig {
        dev_ca_pem: std::env::var("SPECTRA_DEV_CA")
            .ok()
            .and_then(|path| std::fs::read_to_string(path).ok())
            .or_else(|| {
                let exe = std::env::current_exe().ok()?;
                std::fs::read_to_string(exe.parent()?.join("mock-ca.pem")).ok()
            }),
        ..ClientConfig::default()
    };
    #[cfg(not(feature = "dev-ca"))]
    let config = ClientConfig::default();
    ApiClient::new(config).map_err(|e| e.to_string())
}

/// Self-reported build information (informational, DESIGN §12.7).
fn client_info(exe: Option<&PathBuf>) -> ClientInfo {
    ClientInfo {
        version: env!("CARGO_PKG_VERSION").into(),
        protocol: spectra_protocol::PROTOCOL_VERSION.into(),
        git_commit: option_env!("SPECTRA_GIT_COMMIT").map(str::to_owned),
        binary_sha256: exe
            .and_then(|p| spectra_collect::files::sha256_file(p).ok())
            .unwrap_or_else(|| "0".repeat(64)),
    }
}

pub fn run() {
    if tauri::webview_version().is_err() {
        return fatal(&format!(
            "SPECTRA needs Microsoft Edge WebView2 Runtime.\n\nInstall it from Microsoft and start SPECTRA again:\n{WEBVIEW2_URL}\n\nНужен Microsoft Edge WebView2 Runtime. Установите его с сайта Microsoft и запустите SPECTRA снова."
        ));
    }
    let temp = std::env::temp_dir();
    // Folders of crashed runs (NFR-02); a running SPECTRA keeps its own.
    webview_dir::cleanup_stale(&temp, shell::process_is_running);
    let data_dir = match webview_dir::create(&temp) {
        Ok(dir) => dir,
        Err(e) => return fatal(&format!("Cannot create a temporary folder: {e}")),
    };
    let api = match api_client() {
        Ok(api) => Arc::new(api),
        Err(e) => {
            webview_dir::remove(&data_dir, Duration::from_secs(1));
            return fatal(&format!("Cannot set up the network client: {e}"));
        }
    };
    let exe = std::env::current_exe().ok();
    let file_name = exe
        .as_ref()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned());

    let handle: Arc<OnceLock<AppHandle>> = Arc::new(OnceLock::new());
    let emit_handle = Arc::clone(&handle);
    let exit_handle = Arc::clone(&handle);
    let flow = Flow::new(
        api,
        client_info(exe.as_ref()),
        tauri::async_runtime::handle().inner().clone(),
        Arc::new(move |model| {
            if let Some(app) = emit_handle.get() {
                let _ = app.emit("model", model);
            }
        }),
        Arc::new(move || {
            let Some(app) = exit_handle.get() else {
                return;
            };
            // Destroy the window rather than `exit`: that closes WebView2, whose
            // processes then let go of the data folder; the app exits when its
            // last window is gone. With `exit` alone WebView2 lived on until the
            // process ended and the folder stayed (P7 live run).
            match app.get_webview_window("main") {
                Some(window) if window.destroy().is_ok() => {}
                _ => app.exit(0),
            }
        }),
        Duration::from_secs(u64::from(CLOSE_AFTER_SECS)),
    );

    let setup_flow = Arc::clone(&flow);
    let close_flow = Arc::clone(&flow);
    let permission_flow = Arc::clone(&flow);
    let window_dir = data_dir.clone();
    let app = tauri::Builder::default()
        .manage(Arc::clone(&flow))
        .invoke_handler(tauri::generate_handler![
            ipc::model,
            ipc::submit_link,
            ipc::consent,
            ipc::end_check,
            ipc::send_chat,
            ipc::sent_view,
            ipc::close,
            ipc::retry,
            ipc::media_negotiate,
            ipc::media_status
        ])
        .setup(move |app| {
            let _ = handle.set(app.handle().clone());
            // Development builds talk to a MediaMTX on 127.0.0.1, whose ICE
            // candidates Chromium ignores without this flag (P0 spike).
            #[cfg(feature = "dev-ca")]
            let browser_args = format!("{BROWSER_ARGS} --allow-loopback-in-peer-connection");
            #[cfg(not(feature = "dev-ca"))]
            let browser_args = BROWSER_ARGS.to_owned();
            WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
                .title("SPECTRA")
                .inner_size(1120.0, 760.0)
                .min_inner_size(900.0, 640.0)
                .center()
                .data_directory(window_dir)
                .additional_browser_args(&browser_args)
                // Only the app's own pages, never a new window (P9 audit).
                .on_navigation(crate::is_app_url)
                .on_new_window(|_, _| NewWindowResponse::Deny)
                // The player agreed to the microphone on the consent screen: no
                // second prompt from WebView2. Nothing else is ever granted.
                .on_permission_request(move |_, kind| match kind {
                    PermissionKind::Microphone if permission_flow.media_allowed() => {
                        PermissionResponse::Allow
                    }
                    _ => PermissionResponse::Deny,
                })
                .build()?;
            // The clipboard is read only when the file name names no session.
            let clipboard = match file_name.as_deref() {
                Some(name)
                    if spectra_protocol::session_source::SessionSource::from_file_name(name)
                        .is_ok() =>
                {
                    None
                }
                _ => shell::clipboard_text(),
            };
            setup_flow.start(file_name.as_deref(), clipboard);
            Ok(())
        })
        .on_window_event(move |window, event| {
            // Closing the window during a session is "End check": ask first (D29).
            if let WindowEvent::CloseRequested { api, .. } = event
                && close_flow.session_active()
            {
                api.prevent_close();
                let _ = window.emit("confirm_end", ());
            }
        })
        .build(tauri::generate_context!());
    let app = match app {
        Ok(app) => app,
        Err(e) => {
            webview_dir::remove(&data_dir, Duration::from_secs(5));
            return fatal(&format!("SPECTRA could not open its window: {e}"));
        }
    };
    // The window is gone by now (closed by the player or destroyed by the flow's
    // exit), so WebView2's processes are ending and release the folder within
    // moments (250 ms in the P7 live run); `remove` retries meanwhile.
    let code = app.run_return(|_, _| {});
    // `exit` runs no destructors: let the session (and its key, zeroized on
    // drop) go first where nothing else holds it.
    drop(flow);
    webview_dir::remove(&data_dir, Duration::from_secs(15));
    std::process::exit(code);
}
