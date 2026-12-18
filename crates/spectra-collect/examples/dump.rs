//! Runs every P4 collector on this machine and prints the facts as JSON.
//! Windows only; run from an elevated terminal (the client always runs elevated, D11):
//!
//! ```powershell
//! cargo run -p spectra-collect --example dump > dump.json
//! ```
//!
//! Nothing is sent anywhere. Check the output with `docs/WINDOWS_TESTING.md`.

#[cfg(not(windows))]
fn main() {
    eprintln!("spectra-collect dump runs on Windows only");
    std::process::exit(2);
}

#[cfg(windows)]
fn main() {
    use serde_json::json;
    use spectra_collect::win::{displays, identity, os, process};
    use spectra_collect::{Collected, cs2, steam};

    fn outcome<T>(c: &Collected<T>) -> serde_json::Value {
        json!({ "status": c.status, "truncated": c.truncated, "limitations": c.limitations, "errors": c.errors })
    }

    let started = std::time::Instant::now();
    let os = os::os_info();
    let elevation = identity::elevation();
    let monitors = displays::monitor_count();
    let player_sid = elevation.value.interactive_sid.clone();
    let steam_identity = identity::steam(player_sid.as_deref());
    let (steam_value, steam_root) = &steam_identity.value;

    let account_ids: Vec<u32> = steam_value
        .iter()
        .flat_map(|s| s.known_accounts.iter())
        .filter_map(|a| {
            a.steamid64
                .parse()
                .ok()
                .and_then(steam::account_id_from_steamid64)
        })
        .collect();
    let cs2 = steam_root.as_ref().and_then(|root| {
        let location = cs2::locate(root)?;
        let active = steam_value
            .as_ref()
            .and_then(|s| s.active_steamid64.as_deref())
            .and_then(|id| id.parse().ok())
            .and_then(steam::account_id_from_steamid64);
        let options = active.and_then(|id| cs2::launch_options(root, id));
        Some(cs2::inventory(root, &location, &account_ids, options))
    });
    let processes = process::processes();

    let dump = json!({
        "elapsed_ms": started.elapsed().as_millis() as u64,
        "os": { "value": os.value.0, "security": os.value.1, "check": outcome(&os) },
        "elevation": { "value": elevation.value, "check": outcome(&elevation) },
        "displays": { "count": monitors.value, "check": outcome(&monitors) },
        "steam": { "value": steam_value, "root": steam_root, "check": outcome(&steam_identity) },
        "cs2": cs2.as_ref().map(|c| json!({ "value": c.value, "check": outcome(c) })),
        "processes": { "count": processes.value.len(), "value": processes.value, "check": outcome(&processes) },
    });
    match serde_json::to_string_pretty(&dump) {
        Ok(text) => println!("{text}"),
        Err(e) => {
            eprintln!("cannot serialize: {e}");
            std::process::exit(1);
        }
    }
}
