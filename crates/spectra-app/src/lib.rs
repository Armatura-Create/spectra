//! SPECTRA client application (phase P7): the session flow and the view model
//! (any OS, tested against the mock server), the Tauri window and IPC (Windows).

pub mod flow;
pub mod media_bridge;
pub mod model;
pub mod webview_dir;

#[cfg(windows)]
pub mod app;
#[cfg(windows)]
mod ipc;

/// The window shows only the app's own pages: Tauri serves them from
/// `http://tauri.localhost` on Windows (`tauri://localhost` elsewhere). Any other
/// navigation, such as a link that slipped into untrusted text, is cancelled.
pub fn is_app_url(url: &url::Url) -> bool {
    let own_host = match url.scheme() {
        "http" | "https" => "tauri.localhost",
        "tauri" => "localhost",
        _ => return false,
    };
    url.host_str() == Some(own_host)
        && url.port().is_none()
        && url.username().is_empty()
        && url.password().is_none()
}

/// The WebView's limits are configuration: these tests keep it strict
/// (DESIGN §4: own resources only, JS never goes to the network).
#[cfg(test)]
mod security_tests {
    use std::collections::BTreeMap;

    fn conf() -> serde_json::Value {
        serde_json::from_str(include_str!("../tauri.conf.json")).unwrap()
    }

    fn csp() -> BTreeMap<String, Vec<String>> {
        conf()["app"]["security"]["csp"]
            .as_str()
            .unwrap()
            .split(';')
            .filter_map(|d| {
                let mut words = d.split_whitespace().map(str::to_owned);
                Some((words.next()?, words.collect()))
            })
            .collect()
    }

    #[test]
    fn csp_allows_only_the_app_itself() {
        let csp = csp();
        let only_self = vec!["'self'".to_owned()];
        for directive in ["default-src", "script-src", "style-src", "font-src"] {
            assert_eq!(csp.get(directive), Some(&only_self), "{directive}");
        }
        assert_eq!(
            csp["connect-src"],
            ["ipc:", "http://ipc.localhost"],
            "IPC only: JS never talks to the network"
        );
        for directive in ["object-src", "base-uri", "form-action", "frame-src"] {
            assert_eq!(csp[directive], ["'none'"], "{directive}");
        }
        for (directive, sources) in &csp {
            for source in sources {
                assert!(
                    !source.contains("unsafe")
                        && source != "*"
                        && source != "https:"
                        && source != "http:",
                    "{directive} allows {source}"
                );
                if source.starts_with("http") {
                    assert_eq!(source, "http://ipc.localhost", "{directive}");
                }
            }
        }
        let security = &conf()["app"]["security"];
        assert!(
            security
                .get("dangerousDisableAssetCspModification")
                .is_none()
        );
        assert_eq!(security["freezePrototype"], true);
    }

    #[test]
    fn the_window_stays_on_the_app_pages() {
        let url = |s: &str| url::Url::parse(s).unwrap();
        for own in [
            "http://tauri.localhost/index.html",
            "http://tauri.localhost/",
            "https://tauri.localhost/assets/x.js",
            "tauri://localhost/index.html",
        ] {
            assert!(crate::is_app_url(&url(own)), "{own}");
        }
        for foreign in [
            "https://evil.example/",
            "http://tauri.localhost.evil.example/",
            "http://tauri.localhost:8080/",
            "http://user@tauri.localhost/",
            "http://ipc.localhost/model",
            "file:///C:/Windows/System32/",
            "javascript:alert(1)",
            "data:text/html,<p>x</p>",
            "about:blank",
        ] {
            assert!(!crate::is_app_url(&url(foreign)), "{foreign}");
        }
    }

    /// P9 audit of the IPC surface: no command signs data the UI chooses, reads
    /// files or takes URLs, keys or tokens. A new command fails this test on
    /// purpose: audit it, then extend the list.
    #[test]
    fn ipc_surface_is_the_audited_one() {
        let app = include_str!("app.rs");
        let handlers = app
            .split("generate_handler![")
            .nth(1)
            .and_then(|rest| rest.split(']').next())
            .unwrap();
        let commands: Vec<&str> = handlers
            .split(',')
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .collect();
        assert_eq!(
            commands,
            [
                "ipc::model",
                "ipc::submit_link",
                "ipc::consent",
                "ipc::end_check",
                "ipc::send_chat",
                "ipc::sent_view",
                "ipc::close",
                "ipc::retry",
                "ipc::media_negotiate",
                "ipc::media_status",
            ]
        );
        let ipc = include_str!("ipc.rs");
        assert_eq!(ipc.matches("#[tauri::command]").count(), commands.len());
        let code: String = ipc
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n")
            .to_lowercase();
        for forbidden in ["path", "url", "std::fs", "sign", "key", "token", "secret"] {
            assert!(!code.contains(forbidden), "IPC code mentions `{forbidden}`");
        }
    }

    #[test]
    fn the_window_may_only_listen_to_events() {
        let capability: serde_json::Value =
            serde_json::from_str(include_str!("../capabilities/main.json")).unwrap();
        assert_eq!(capability["windows"], serde_json::json!(["main"]));
        assert_eq!(
            capability["permissions"],
            serde_json::json!(["core:event:allow-listen", "core:event:allow-unlisten"]),
            "no file system, shell, HTTP or other plugin access"
        );
    }
}
