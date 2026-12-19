//! `history.usn` (DESIGN §9.7): the NTFS change journal of every fixed NTFS
//! volume, read with `FSCTL_QUERY_USN_JOURNAL` / `FSCTL_READ_USN_JOURNAL` (no raw
//! disk reads). Only executables created, deleted or renamed within the window;
//! one record per file session (`ReturnOnlyOnClose`). Folder names are resolved
//! through `OpenFileById` with `FILE_READ_ATTRIBUTES` only. Needs elevation.

use std::collections::HashMap;
use std::mem::size_of;
use std::time::Instant;

use spectra_protocol::report::{CheckStatus, Coverage, UsnEntry, UsnJournal};
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_JOURNAL_NOT_ACTIVE, GENERIC_READ, HANDLE,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAGS_AND_ATTRIBUTES, FILE_ID_DESCRIPTOR,
    FILE_ID_DESCRIPTOR_0, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FileIdType, GetDriveTypeW, GetFinalPathNameByHandleW, GetVolumeInformationW,
    OPEN_EXISTING, OpenFileById, VOLUME_NAME_DOS,
};
use windows::Win32::System::IO::DeviceIoControl;
use windows::Win32::System::Ioctl::{
    FSCTL_QUERY_USN_JOURNAL, FSCTL_READ_USN_JOURNAL, READ_USN_JOURNAL_DATA_V0, USN_JOURNAL_DATA_V0,
};
use windows::core::PCWSTR;

use super::{OwnedHandle, from_wide, wide};
use crate::Collected;
use crate::usn::{self, INTERESTING, Record};

pub const MAX_USN_ENTRIES: usize = 5000;
const READ_BUFFER: usize = 1024 * 1024;
const DRIVE_FIXED: u32 = 3;
/// Journal ids are FILETIMEs of creation in practice; not before 2000-01-01.
const PLAUSIBLE_ID_FROM: i64 = 946_684_800;

/// Fixed drives formatted with NTFS (`C:`).
fn ntfs_volumes() -> Vec<String> {
    (b'A'..=b'Z')
        .map(|l| format!("{}:", char::from(l)))
        .filter(|drive| {
            let root = wide(&format!("{drive}\\"));
            // SAFETY: NUL-terminated root path.
            if unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) } != DRIVE_FIXED {
                return false;
            }
            let mut fs = [0u16; 32];
            // SAFETY: NUL-terminated root; the file system name buffer is a slice.
            unsafe {
                GetVolumeInformationW(PCWSTR(root.as_ptr()), None, None, None, None, Some(&mut fs))
            }
            .is_ok()
                && from_wide(&fs).eq_ignore_ascii_case("NTFS")
        })
        .collect()
}

fn ioctl<I, O>(
    volume: HANDLE,
    code: u32,
    input: Option<&I>,
    output: &mut [O],
) -> windows::core::Result<usize> {
    let mut returned = 0u32;
    let in_size = input.map_or(0, |_| size_of::<I>());
    let out_size = std::mem::size_of_val(output);
    // SAFETY: `volume` is an open volume handle; the input is a whole `I` and the
    // output buffer is writable for `out_size` bytes; no overlapped I/O.
    unsafe {
        DeviceIoControl(
            volume,
            code,
            input.map(|i| std::ptr::from_ref(i).cast()),
            u32::try_from(in_size).unwrap_or(0),
            Some(output.as_mut_ptr().cast()),
            u32::try_from(out_size).unwrap_or(0),
            Some(&mut returned),
            None,
        )
    }?;
    Ok(returned as usize)
}

/// `(next USN, records)` from `start`; `None` on error.
fn read(
    volume: HANDLE,
    journal: u64,
    start: i64,
    mask: u32,
    on_close: bool,
    buffer: &mut [u64],
) -> Option<(i64, Vec<Record>)> {
    let request = READ_USN_JOURNAL_DATA_V0 {
        StartUsn: start,
        ReasonMask: mask,
        ReturnOnlyOnClose: u32::from(on_close),
        Timeout: 0,
        BytesToWaitFor: 0,
        UsnJournalID: journal,
    };
    let returned = ioctl(volume, FSCTL_READ_USN_JOURNAL, Some(&request), buffer).ok()?;
    let bytes: Vec<u8> = buffer
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .take(returned)
        .collect();
    let (next, records, _) = usn::parse_records(&bytes)?;
    Some((next, records))
}

/// Folder path of a file id, cached; `None` if it no longer exists.
fn folder(volume: HANDLE, id: u64, cache: &mut HashMap<u64, Option<String>>) -> Option<String> {
    if let Some(known) = cache.get(&id) {
        return known.clone();
    }
    let descriptor = FILE_ID_DESCRIPTOR {
        dwSize: u32::try_from(size_of::<FILE_ID_DESCRIPTOR>()).unwrap_or(0),
        Type: FileIdType,
        Anonymous: FILE_ID_DESCRIPTOR_0 {
            FileId: i64::from_ne_bytes(id.to_ne_bytes()),
        },
    };
    // SAFETY: valid volume handle and descriptor; read-attributes access only.
    let resolved = unsafe {
        OpenFileById(
            volume,
            &descriptor,
            FILE_READ_ATTRIBUTES.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            FILE_FLAG_BACKUP_SEMANTICS,
        )
    }
    .ok()
    .and_then(|handle| {
        let handle = OwnedHandle(handle);
        let mut buffer = vec![0u16; 2048];
        // SAFETY: valid handle; the buffer length is the slice length.
        let n =
            unsafe { GetFinalPathNameByHandleW(handle.0, &mut buffer, VOLUME_NAME_DOS) } as usize;
        (n > 0 && n < buffer.len()).then(|| {
            let path = from_wide(&buffer[..n]);
            path.strip_prefix(r"\\?\")
                .map(str::to_owned)
                .unwrap_or(path)
        })
    });
    cache.insert(id, resolved.clone());
    resolved
}

struct Volume {
    journal: UsnJournal,
    oldest: Option<i64>,
    created_in_window: bool,
    entries: Vec<UsnEntry>,
    complete: bool,
}

fn volume(
    drive: &str,
    since: i64,
    deadline: Instant,
    room: usize,
) -> Result<Volume, windows::core::Error> {
    let path = wide(&format!(r"\\.\{drive}"));
    // SAFETY: NUL-terminated device path; read access, shared; no template.
    let handle = unsafe {
        CreateFileW(
            PCWSTR(path.as_ptr()),
            GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        )
    }?;
    let handle = OwnedHandle(handle);
    let mut data = [USN_JOURNAL_DATA_V0::default()];
    ioctl::<(), _>(handle.0, FSCTL_QUERY_USN_JOURNAL, None, &mut data)?;
    let data = data[0];
    let mut buffer = vec![0u64; READ_BUFFER / 8];

    let oldest = read(
        handle.0,
        data.UsnJournalID,
        data.FirstUsn,
        u32::MAX,
        false,
        &mut buffer[..8192],
    )
    .and_then(|(_, records)| {
        records
            .first()
            .and_then(|r| crate::filetime_to_unix(r.timestamp))
    });
    let created = crate::filetime_to_unix(data.UsnJournalID)
        .filter(|&t| t >= PLAUSIBLE_ID_FROM && t <= crate::unix_now() + 86_400);
    let mut cache = HashMap::new();
    let mut entries = Vec::new();
    let mut start = data.FirstUsn;
    let mut complete = true;
    while start < data.NextUsn {
        if Instant::now() >= deadline || entries.len() >= room {
            complete = false;
            break;
        }
        let Some((next, records)) = read(
            handle.0,
            data.UsnJournalID,
            start,
            INTERESTING,
            true,
            &mut buffer,
        ) else {
            complete = false;
            break;
        };
        for record in records.iter().filter(|r| r.is_interesting()) {
            let Some(unix) = crate::filetime_to_unix(record.timestamp).filter(|&t| t >= since)
            else {
                continue;
            };
            let parent = folder(handle.0, record.parent_id, &mut cache)
                .unwrap_or_else(|| format!(r"{drive}\<unknown folder>"));
            entries.push(UsnEntry {
                volume: drive.into(),
                usn: record.usn.to_string(),
                timestamp: crate::rfc3339(unix).unwrap_or_default(),
                path: format!(r"{parent}\{}", record.name),
                reasons: usn::reason_names(record.reason),
            });
        }
        if next <= start {
            break;
        }
        start = next;
    }
    Ok(Volume {
        journal: UsnJournal {
            volume: drive.into(),
            journal_id: data.UsnJournalID.to_string(),
            oldest_record_at: oldest.and_then(crate::rfc3339),
        },
        oldest,
        created_in_window: created.is_some_and(|t| t >= since),
        entries,
        complete,
    })
}

pub fn collect(
    since: i64,
    window_days: u16,
    deadline: Instant,
) -> Collected<(Vec<UsnJournal>, Vec<UsnEntry>)> {
    let mut collected = Collected::completed((Vec::new(), Vec::new()));
    let volumes = ntfs_volumes();
    let mut covered_from: Option<i64> = None;
    let mut denied = 0;
    for drive in &volumes {
        let room = MAX_USN_ENTRIES.saturating_sub(collected.value.1.len());
        match volume(drive, since, deadline, room) {
            Ok(v) => {
                if !v.complete {
                    collected.mark_truncated();
                }
                if v.created_in_window {
                    collected
                        .limitations
                        .push("usn_journal_created_in_window".into());
                    collected.note("usn_journal_created_in_window", drive.clone());
                }
                if let Some(oldest) = v.oldest {
                    covered_from = Some(covered_from.map_or(oldest, |c| c.max(oldest)));
                }
                collected.value.0.push(v.journal);
                collected.value.1.extend(v.entries);
            }
            Err(e) if e.code() == ERROR_ACCESS_DENIED.to_hresult() => denied += 1,
            Err(e) if e.code() == ERROR_JOURNAL_NOT_ACTIVE.to_hresult() => {
                collected.limitations.push("usn_journal_inactive".into());
                collected.note("usn_journal_inactive", drive.clone());
            }
            Err(e) => collected.note("usn", format!("{drive}: {e}")),
        }
    }
    if denied > 0 && denied == volumes.len() {
        return Collected::unavailable((Vec::new(), Vec::new()), "requires_administrator");
    }
    if covered_from.is_some_and(|c| c > since) {
        collected
            .limitations
            .push("usn_journal_shorter_than_window".into());
    }
    collected.limitations.sort();
    collected.limitations.dedup();
    collected.coverage = Some(Coverage {
        from: covered_from.map(|c| c.max(since)).and_then(crate::rfc3339),
        to: crate::rfc3339(crate::unix_now()),
        requested_days: window_days,
    });
    if volumes.is_empty() {
        collected.status = CheckStatus::Unavailable;
        collected.limitations.push("no_fixed_ntfs_volumes".into());
    }
    collected
}
