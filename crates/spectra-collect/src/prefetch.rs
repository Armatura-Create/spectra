//! `history.prefetch` (DESIGN §9.7): `%SystemRoot%\Prefetch\*.pf`, Windows 10/11
//! format (SCCA versions 30 and 31), MAM-compressed. Only programs that ran
//! within the window, with in-window run times and the executables they loaded.
//!
//! Layout (offsets from the file start; libscca's "Windows Prefetch File format"):
//! `0x00` version, `0x04` `SCCA`, `0x10` executable name (UTF-16, 60 bytes),
//! `0x4C` path hash, `0x54` file information: metrics offset, …, `0x64` file name
//! strings offset and `0x68` size, `0x80` 8 last run times (FILETIME), then the
//! run count at `0xD0` (file information of 220 bytes, metrics at `0x130`) or
//! `0xC8` (212 bytes, metrics at `0x128`).

pub mod mam;

use std::io::ErrorKind;
use std::path::Path;

use spectra_protocol::report::{CheckStatus, PrefetchEntry};

use crate::Collected;
use crate::files::{EXECUTABLE_EXTENSIONS, has_extension};

pub const MAX_PREFETCH_FILES: usize = 4096;
pub const MAX_PF_BYTES: usize = 8 * 1024 * 1024;
/// Executables kept per program (Prefetch also lists data files: not sent, D14).
pub const MAX_REFERENCED: usize = 256;
const MAX_NAMES_SCANNED: usize = 16_384;

/// Decompresses `(payload, uncompressed size)` of a MAM container.
pub type Decompress<'a> = &'a dyn Fn(&[u8], usize) -> Option<Vec<u8>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parsed {
    pub version: u32,
    pub executable: String,
    pub path_hash: u32,
    pub run_count: u32,
    /// Unix seconds, most recent first.
    pub last_runs: Vec<i64>,
    /// Every file name recorded (device paths, upper case).
    pub files: Vec<String>,
}

fn u32_at(data: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        data.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn u64_at(data: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        data.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

fn utf16(bytes: &[u8]) -> Vec<u16> {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect()
}

/// Parses an uncompressed SCCA file (versions 30 and 31).
pub fn parse(data: &[u8]) -> Result<Parsed, &'static str> {
    let version = u32_at(data, 0).ok_or("truncated")?;
    if data
        .get(..8)
        .is_some_and(|head| head.iter().all(|&b| b == 0))
    {
        // Seen after a crash: Windows had allocated the file but not written it.
        return Err("zeroed_file");
    }
    if data.get(4..8) != Some(b"SCCA") {
        return Err("not_scca");
    }
    if !matches!(version, 30 | 31) {
        return Err("unsupported_version");
    }
    let name_units = utf16(data.get(0x10..0x10 + 60).ok_or("truncated")?);
    let name_end = name_units
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(name_units.len());
    let executable = String::from_utf16_lossy(&name_units[..name_end]);
    let path_hash = u32_at(data, 0x4C).ok_or("truncated")?;
    let metrics_offset = u32_at(data, 0x54).ok_or("truncated")?;
    let run_count_at = if metrics_offset >= 0x130 { 0xD0 } else { 0xC8 };
    let run_count = u32_at(data, run_count_at).ok_or("truncated")?;

    let mut last_runs: Vec<i64> = (0..8)
        .filter_map(|i| u64_at(data, 0x80 + i * 8))
        .filter_map(crate::filetime_to_unix)
        .collect();
    last_runs.sort_unstable_by(|a, b| b.cmp(a));

    let strings_offset = u32_at(data, 0x64).ok_or("truncated")? as usize;
    let strings_size = u32_at(data, 0x68).ok_or("truncated")? as usize;
    let strings = strings_offset
        .checked_add(strings_size)
        .and_then(|end| data.get(strings_offset..end))
        .ok_or("bad_strings_offset")?;
    let files = utf16(strings)
        .split(|&c| c == 0)
        .filter(|name| !name.is_empty())
        .take(MAX_NAMES_SCANNED)
        .map(String::from_utf16_lossy)
        .collect();
    Ok(Parsed {
        version,
        executable,
        path_hash,
        run_count,
        last_runs,
        files,
    })
}

/// The report entry if the program ran at or after `since`; only in-window run
/// times and executable files are kept (D14).
pub fn entry(parsed: Parsed, since: i64) -> Option<PrefetchEntry> {
    let last_runs: Vec<String> = parsed
        .last_runs
        .iter()
        .filter(|&&t| t >= since)
        .filter_map(|&t| crate::rfc3339(t))
        .collect();
    if last_runs.is_empty() {
        return None;
    }
    let referenced_executables = parsed
        .files
        .into_iter()
        .filter(|f| has_extension(Path::new(f), &EXECUTABLE_EXTENSIONS))
        .take(MAX_REFERENCED)
        .collect();
    Some(PrefetchEntry {
        executable: parsed.executable,
        path_hash: format!("{:08X}", parsed.path_hash),
        run_count: parsed.run_count,
        last_runs,
        referenced_executables,
    })
}

/// Decompresses (if MAM) and parses one Prefetch file.
pub fn read(bytes: &[u8], decompress: Decompress<'_>) -> Result<Parsed, &'static str> {
    match mam::split(bytes) {
        Some((size, payload)) => {
            let raw = decompress(payload, size).ok_or("decompression_failed")?;
            parse(&raw)
        }
        None => parse(bytes),
    }
}

/// The `history.prefetch` check over `dir` (`%SystemRoot%\Prefetch`).
pub fn collect(
    dir: &Path,
    since: i64,
    decompress: Decompress<'_>,
) -> Collected<Vec<PrefetchEntry>> {
    let listing = match std::fs::read_dir(dir) {
        Ok(listing) => listing,
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            return Collected::unavailable(Vec::new(), "requires_administrator");
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Collected::unavailable(Vec::new(), "prefetch_folder_missing");
        }
        Err(e) => {
            let mut failed = Collected::completed(Vec::new());
            failed.note("prefetch_folder", crate::probes::io_code(&e));
            failed.status = CheckStatus::Failed;
            return failed;
        }
    };
    let mut files: Vec<_> = listing
        .flatten()
        .map(|entry| entry.path())
        .filter(|p| has_extension(p, &["pf"]))
        .collect();
    files.sort();
    let mut collected = Collected::completed(Vec::new());
    if files.is_empty() {
        // With Prefetch on, Windows keeps files here: empty means cleared or off.
        collected.limitations.push("prefetch_empty".into());
    }
    if files.len() > MAX_PREFETCH_FILES {
        files.truncate(MAX_PREFETCH_FILES);
        collected.mark_truncated();
    }
    let mut failures = 0usize;
    let mut first_failure = None;
    let read_file = |path: &Path| {
        crate::appx::read_bounded(path, MAX_PF_BYTES)
            .ok_or("unreadable")
            .and_then(|bytes| read(&bytes, decompress))
    };
    for path in &files {
        // Windows rewrites a file ~10 s after each launch (this scan's own
        // included): a read in the middle of that is retried once.
        let parsed = read_file(path).or_else(|_| {
            std::thread::sleep(std::time::Duration::from_millis(500));
            read_file(path)
        });
        match parsed {
            Ok(parsed) => collected.value.extend(entry(parsed, since)),
            Err(reason) => {
                failures += 1;
                let name = path.file_name().map(|n| n.to_string_lossy().into_owned());
                first_failure.get_or_insert((reason, name.unwrap_or_default()));
            }
        }
    }
    if let Some((reason, name)) = first_failure {
        collected.note(
            "prefetch_parse_errors",
            format!(
                "{failures} of {} files not read (first: {name}: {reason})",
                files.len()
            ),
        );
    }
    collected
        .value
        .sort_by(|a, b| (&a.executable, &a.path_hash).cmp(&(&b.executable, &b.path_hash)));
    collected
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::files::tests::TempDir;

    /// A synthetic SCCA v30 file (212-byte file information, run count at 0xC8).
    pub(crate) fn scca(name: &str, hash: u32, runs: &[i64], count: u32, files: &[&str]) -> Vec<u8> {
        let mut data = vec![0u8; 0x128];
        data[0..4].copy_from_slice(&30u32.to_le_bytes());
        data[4..8].copy_from_slice(b"SCCA");
        for (i, unit) in name.encode_utf16().take(29).enumerate() {
            data[0x10 + i * 2..0x12 + i * 2].copy_from_slice(&unit.to_le_bytes());
        }
        data[0x4C..0x50].copy_from_slice(&hash.to_le_bytes());
        data[0x54..0x58].copy_from_slice(&0x128u32.to_le_bytes());
        for (i, &unix) in runs.iter().take(8).enumerate() {
            data[0x80 + i * 8..0x88 + i * 8]
                .copy_from_slice(&crate::unix_to_filetime(unix).to_le_bytes());
        }
        data[0xC8..0xCC].copy_from_slice(&count.to_le_bytes());
        let strings: Vec<u8> = files
            .iter()
            .flat_map(|f| f.encode_utf16().chain([0]))
            .flat_map(u16::to_le_bytes)
            .collect();
        let offset = data.len() as u32;
        data[0x64..0x68].copy_from_slice(&offset.to_le_bytes());
        data[0x68..0x6C].copy_from_slice(&(strings.len() as u32).to_le_bytes());
        data.extend(strings);
        data
    }

    const DAY: i64 = 86_400;
    const NOW: i64 = 1_797_676_985;

    #[test]
    fn parses_names_hash_runs_and_files() {
        let data = scca(
            "LOADER.EXE",
            0xA1B2_C3D4,
            &[NOW - 40 * DAY, NOW, NOW - DAY],
            7,
            &[
                r"\VOLUME{01d}\USERS\P\DOWNLOADS\LOADER.EXE",
                r"\VOLUME{01d}\WINDOWS\SYSTEM32\NTDLL.DLL",
                r"\VOLUME{01d}\USERS\P\CONFIG.INI",
            ],
        );
        let parsed = parse(&data).unwrap();
        assert_eq!(parsed.executable, "LOADER.EXE");
        assert_eq!(parsed.run_count, 7);
        assert_eq!(parsed.last_runs, [NOW, NOW - DAY, NOW - 40 * DAY]);
        assert_eq!(parsed.files.len(), 3);

        let entry = entry(parsed, NOW - 30 * DAY).unwrap();
        assert_eq!(entry.path_hash, "A1B2C3D4");
        assert_eq!(entry.last_runs.len(), 2, "only runs inside the window");
        assert_eq!(
            entry.referenced_executables,
            [
                r"\VOLUME{01d}\USERS\P\DOWNLOADS\LOADER.EXE",
                r"\VOLUME{01d}\WINDOWS\SYSTEM32\NTDLL.DLL"
            ],
            "data files are not sent"
        );
    }

    #[test]
    fn programs_outside_the_window_are_skipped() {
        let parsed = parse(&scca("OLD.EXE", 1, &[NOW - 40 * DAY], 1, &[])).unwrap();
        assert_eq!(entry(parsed, NOW - 30 * DAY), None);
    }

    #[test]
    fn malformed_files_are_errors_not_panics() {
        let good = scca("A.EXE", 1, &[NOW], 1, &[r"\X\A.EXE"]);
        assert_eq!(parse(&good[..0x40]), Err("truncated"));
        let mut wrong_sig = good.clone();
        wrong_sig[4] = b'X';
        assert_eq!(parse(&wrong_sig), Err("not_scca"));
        assert_eq!(parse(&vec![0u8; 4096]), Err("zeroed_file"));
        let mut old = good.clone();
        old[0..4].copy_from_slice(&23u32.to_le_bytes());
        assert_eq!(parse(&old), Err("unsupported_version"));
        let mut bad_strings = good.clone();
        bad_strings[0x68..0x6C].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(parse(&bad_strings), Err("bad_strings_offset"));
        for len in 0..good.len() {
            let _ = parse(&good[..len]); // never panics
        }
    }

    #[test]
    fn folder_scan_with_mam_and_errors() {
        let dir = TempDir::new("prefetch");
        let raw = scca("CS2.EXE", 0x1234_5678, &[NOW], 3, &[r"\X\CS2.EXE"]);
        // A MAM container whose "compressed" payload our fake decompressor returns as is.
        let mam = [
            b"MAM\x04".as_slice(),
            &(raw.len() as u32).to_le_bytes(),
            &raw,
        ]
        .concat();
        dir.write("CS2.EXE-12345678.pf", &mam);
        dir.write("BROKEN.EXE-00000000.pf", b"MAM\x04\x10\x00\x00\x00garbage");
        dir.write("notes.txt", b"ignored");
        let identity =
            |payload: &[u8], size: usize| (payload.len() == size).then(|| payload.to_vec());
        let collected = collect(&dir.0, NOW - DAY, &identity);
        assert_eq!(collected.value.len(), 1);
        assert_eq!(collected.value[0].executable, "CS2.EXE");
        assert_eq!(collected.status, CheckStatus::Partial);
        assert!(collected.errors[0].message.starts_with("1 of 2 files"));

        let empty = TempDir::new("prefetch-empty");
        let collected = collect(&empty.0, 0, &identity);
        assert_eq!(collected.limitations, ["prefetch_empty"]);
        let missing = collect(&empty.0.join("nope"), 0, &identity);
        assert_eq!(missing.limitations, ["prefetch_folder_missing"]);
    }
}
