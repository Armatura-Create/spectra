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
