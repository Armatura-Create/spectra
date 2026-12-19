//! `history.pca` (D40): the Windows 11 Program Compatibility Assistant's launch
//! record, `%SystemRoot%\appcompat\pca\PcaAppLaunchDic.txt` — one line per
//! program: `C:\path\app.exe|2026-12-19 10:43:05.279` (UTC). Readable without
//! elevation; absent before Windows 11 22H2. No hashes, only path and last launch.

use std::collections::HashMap;
use std::path::Path;

use spectra_protocol::report::PcaEntry;

use crate::Collected;
use crate::files::{EXECUTABLE_EXTENSIONS, has_extension};

pub const MAX_PCA_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_PCA_ENTRIES: usize = 4096;
const MAX_PATH_CHARS: usize = 1024;

/// The record file under the system root.
pub fn record_path(system_root: &Path) -> std::path::PathBuf {
    system_root
        .join("appcompat")
        .join("pca")
        .join("PcaAppLaunchDic.txt")
}

/// `2026-12-19 10:43:05.279` (UTC) → Unix seconds.
fn parse_time(text: &str) -> Option<i64> {
    let text = text.trim();
    let (date, time) = text.split_once(' ')?;
    let mut d = date.split('-');
    let (y, mo, da) = (
        d.next()?.parse().ok()?,
        d.next()?.parse().ok()?,
        d.next()?.parse().ok()?,
    );
    let time = time.split('.').next()?;
    let mut t = time.split(':');
    let (h, mi, s) = (
        t.next()?.parse().ok()?,
        t.next()?.parse().ok()?,
        t.next()?.parse().ok()?,
    );
    crate::civil_to_unix(y, mo, da, h, mi, s)
}

/// UTF-8 (with or without BOM) or UTF-16LE with BOM.
pub fn decode(bytes: &[u8]) -> String {
    if let Some(utf16) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let units: Vec<u16> = utf16
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    String::from_utf8_lossy(bytes).into_owned()
}

/// Executables launched at or after `since`, one entry per path (case-insensitive,
/// latest launch), sorted by path. Returns `(entries, truncated)`.
pub fn parse(text: &str, since: i64) -> (Vec<PcaEntry>, bool) {
    let mut latest: HashMap<String, (String, i64)> = HashMap::new();
    for line in text.lines() {
        let Some((path, time)) = line.rsplit_once('|') else {
            continue;
        };
        let path = path.trim();
        let Some(unix) = parse_time(time) else {
            continue;
        };
        if unix < since
            || path.is_empty()
            || !has_extension(Path::new(path), &EXECUTABLE_EXTENSIONS)
        {
            continue;
        }
        let path: String = path.chars().take(MAX_PATH_CHARS).collect();
        let entry = latest
            .entry(path.to_lowercase())
            .or_insert_with(|| (path, unix));
        entry.1 = entry.1.max(unix);
    }
    let mut entries: Vec<PcaEntry> = latest
        .into_values()
        .filter_map(|(path, unix)| {
            Some(PcaEntry {
                path,
                last_run: crate::rfc3339(unix)?,
            })
        })
        .collect();
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    let truncated = entries.len() > MAX_PCA_ENTRIES;
    entries.truncate(MAX_PCA_ENTRIES);
    (entries, truncated)
}

/// The `history.pca` check.
pub fn collect(system_root: &Path, since: i64) -> Collected<Vec<PcaEntry>> {
    let path = record_path(system_root);
    let bytes = match crate::appx::read_bounded(&path, MAX_PCA_BYTES) {
        Some(bytes) => bytes,
        None if !path.exists() => {
            // Windows 10 and Windows 11 before 22H2 have no such record.
            return Collected::unavailable(Vec::new(), "pca_record_not_present");
        }
        None => {
            let mut collected = Collected::completed(Vec::new());
            collected.note("pca_unreadable", "record too large or unreadable");
            collected.status = spectra_protocol::report::CheckStatus::Failed;
            return collected;
        }
    };
    let (entries, truncated) = parse(&decode(&bytes), since);
    let mut collected = Collected::completed(entries);
    collected
        .limitations
        .push("pca_keeps_last_launch_only".into());
    if truncated {
        collected.mark_truncated();
    }
    collected
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launches_in_the_window_one_per_program() {
        let since = crate::civil_to_unix(2026, 12, 1, 0, 0, 0).unwrap();
        let text = "\
C:\\Program Files\\Tool\\tool.exe|2026-12-19 10:43:05.279\r\n\
C:\\old\\before.exe|2026-11-30 23:59:59.999\n\
c:\\program files\\tool\\TOOL.EXE|2026-12-20 08:00:00.000\n\
C:\\Users\\p\\Downloads\\readme.txt|2026-12-19 10:00:00.000\n\
broken line without a bar\n\
C:\\x\\bad-time.exe|yesterday\n\
C:\\Games\\loader.exe|2026-12-02 01:02:03.004\n";
        let (entries, truncated) = parse(text, since);
        assert!(!truncated);
        let got: Vec<_> = entries
            .iter()
            .map(|e| (e.path.as_str(), e.last_run.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("C:\\Games\\loader.exe", "2026-12-02T01:02:03Z"),
                ("C:\\Program Files\\Tool\\tool.exe", "2026-12-20T08:00:00Z"),
            ]
        );
    }

    #[test]
    fn both_encodings_decode() {
        assert_eq!(decode(b"\xEF\xBB\xBFC:\\a.exe|x"), "C:\\a.exe|x");
        let utf16: Vec<u8> = [0xFF, 0xFE]
            .into_iter()
            .chain("C:\\a.exe".encode_utf16().flat_map(u16::to_le_bytes))
            .collect();
        assert_eq!(decode(&utf16), "C:\\a.exe");
    }

    #[test]
    fn missing_record_is_unavailable() {
        let dir = crate::files::tests::TempDir::new("pca");
        let collected = collect(&dir.0, 0);
        assert_eq!(
            collected.status,
            spectra_protocol::report::CheckStatus::Unavailable
        );
        assert_eq!(collected.limitations, ["pca_record_not_present"]);

        dir.write(
            "appcompat/pca/PcaAppLaunchDic.txt",
            b"C:\\x\\a.exe|2026-12-19 10:43:05.279\n",
        );
        let collected = collect(&dir.0, 0);
        assert_eq!(collected.value.len(), 1);
        assert_eq!(
            collected.status,
            spectra_protocol::report::CheckStatus::Completed
        );
    }
}
