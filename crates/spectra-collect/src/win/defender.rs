//! `defender` (DESIGN §9.10): Microsoft Defender exclusions and real-time
//! protection from the registry. Exclusion keys can be closed even to
//! administrators on newer builds: then `exclusions_accessible = false`.

use spectra_protocol::report::DefenderInfo;
use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND};
use windows_registry::LOCAL_MACHINE;

use crate::Collected;

const MAX_EXCLUSIONS: usize = 512;
const LOCAL: &str = r"SOFTWARE\Microsoft\Windows Defender";
const POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows Defender";

enum Read {
    Names(Vec<String>),
    Missing,
    Denied,
}

fn value_names(path: &str) -> Read {
    match LOCAL_MACHINE.open(path) {
        Ok(key) => match key.values() {
            Ok(values) => Read::Names(values.map(|(name, _)| name).take(MAX_EXCLUSIONS).collect()),
            Err(_) => Read::Denied,
        },
        Err(e) if e.code() == ERROR_FILE_NOT_FOUND.to_hresult() => Read::Missing,
        Err(e) if e.code() == ERROR_ACCESS_DENIED.to_hresult() => Read::Denied,
        Err(_) => Read::Denied,
    }
}

pub fn collect() -> Collected<DefenderInfo> {
    let mut accessible = true;
    let mut lists: [Vec<String>; 3] = Default::default();
    for (list, kind) in lists.iter_mut().zip(["Paths", "Processes", "Extensions"]) {
        for base in [LOCAL, POLICY] {
            match value_names(&format!(r"{base}\Exclusions\{kind}")) {
                Read::Names(names) => list.extend(names),
                Read::Missing => {}
                Read::Denied => accessible = false,
            }
        }
        list.sort();
        list.dedup();
    }
    // A key without the value means the default: monitoring on.
    let disabled = |base: &str| {
        LOCAL_MACHINE
            .open(format!(r"{base}\Real-Time Protection"))
            .ok()
            .map(|k| k.get_u32("DisableRealtimeMonitoring").unwrap_or(0))
    };
    let realtime_protection = match (disabled(POLICY), disabled(LOCAL)) {
        (Some(1), _) | (_, Some(1)) => Some(false),
        (None, None) => None,
        _ => Some(true),
    };
    let [path_exclusions, process_exclusions, extension_exclusions] = lists;
    let mut collected = Collected::completed(DefenderInfo {
        realtime_protection,
        exclusions_accessible: accessible,
        path_exclusions,
        process_exclusions,
        extension_exclusions,
    });
    // Another antivirus may have replaced Defender; the registry does not say.
    collected
        .limitations
        .push("realtime_state_from_registry".into());
    if !accessible {
        collected
            .limitations
            .push("defender_exclusions_access_denied".into());
        collected.status = spectra_protocol::report::CheckStatus::Partial;
    }
    collected
}
