//! `history.bam` (DESIGN §9.7): Background Activity Moderator — the last run of
//! each program, per user, in `HKLM\SYSTEM\CurrentControlSet\Services\bam\State\
//! UserSettings\<SID>` (older builds: `bam\UserSettings`). Value name: the kernel
//! path; data: a FILETIME followed by padding. Only the player's SID is read.

use std::path::Path;

use spectra_protocol::report::BamEntry;
use windows::Win32::Foundation::ERROR_ACCESS_DENIED;
use windows_registry::{LOCAL_MACHINE, Type};

use crate::Collected;
use crate::files::{EXECUTABLE_EXTENSIONS, has_extension};
use crate::ntpath::Roots;

pub const MAX_BAM_ENTRIES: usize = 4096;
const KEYS: [&str; 2] = [
    r"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings",
    r"SYSTEM\CurrentControlSet\Services\bam\UserSettings",
];

pub fn collect(player_sid: Option<&str>, since: i64, roots: &Roots) -> Collected<Vec<BamEntry>> {
    let Some(sid) = player_sid else {
        return Collected::unavailable(Vec::new(), "player_sid_unknown");
    };
    let mut denied = false;
    let key = KEYS
        .iter()
        .find_map(|base| match LOCAL_MACHINE.open(format!(r"{base}\{sid}")) {
            Ok(key) => Some(key),
            Err(e) => {
                denied |= e.code() == ERROR_ACCESS_DENIED.to_hresult();
                None
            }
        });
    let Some(key) = key else {
        let reason = if denied {
            "requires_administrator"
        } else {
            "bam_not_present"
        };
        return Collected::unavailable(Vec::new(), reason);
    };
    let Ok(values) = key.values() else {
        return Collected::unavailable(Vec::new(), "requires_administrator");
    };
    let mut entries: Vec<BamEntry> = values
        .filter(|(_, value)| value.ty() == Type::Bytes)
        .filter_map(|(name, value)| {
            // Packaged apps are listed by family name, not by path: not files.
            if !name.starts_with('\\') {
                return None;
            }
            let ticks = u64::from_le_bytes(value.get(..8)?.try_into().ok()?);
            let unix = crate::filetime_to_unix(ticks).filter(|&t| t >= since)?;
            let path = roots.to_dos(&name);
            has_extension(Path::new(&path), &EXECUTABLE_EXTENSIONS).then_some(())?;
            Some(BamEntry {
                path,
                last_executed: crate::rfc3339(unix)?,
            })
        })
        .collect();
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    let mut collected = Collected::completed(Vec::new());
    if entries.len() > MAX_BAM_ENTRIES {
        entries.truncate(MAX_BAM_ENTRIES);
        collected.mark_truncated();
    }
    // BAM forgets entries after about a week and on some updates.
    collected
        .limitations
        .push("bam_keeps_recent_entries_only".into());
    collected.value = entries;
    collected
}
