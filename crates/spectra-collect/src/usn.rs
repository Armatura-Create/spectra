//! `history.usn` (DESIGN §9.7): parsing of the NTFS change journal. Reading the
//! volume is in `win::usn`; here are the record layout and the filter.
//!
//! `FSCTL_READ_USN_JOURNAL` output: the next USN (8 bytes), then `USN_RECORD_V2`
//! records: length `0`, version `4`, file id `8`, parent id `16`, USN `24`,
//! FILETIME `32`, reason `40`, attributes `52`, name length `56`, name offset `58`.

use std::path::Path;

use crate::files::{EXECUTABLE_EXTENSIONS, has_extension};

/// `USN_REASON_*` bits and their names in the report.
pub const REASONS: [(u32, &str); 22] = [
    (0x0000_0001, "data_overwrite"),
    (0x0000_0002, "data_extend"),
    (0x0000_0004, "data_truncation"),
    (0x0000_0010, "named_data_overwrite"),
    (0x0000_0020, "named_data_extend"),
    (0x0000_0040, "named_data_truncation"),
    (0x0000_0100, "file_create"),
    (0x0000_0200, "file_delete"),
    (0x0000_0400, "ea_change"),
    (0x0000_0800, "security_change"),
    (0x0000_1000, "rename_old_name"),
    (0x0000_2000, "rename_new_name"),
    (0x0000_4000, "indexable_change"),
    (0x0000_8000, "basic_info_change"),
    (0x0001_0000, "hard_link_change"),
    (0x0002_0000, "compression_change"),
    (0x0004_0000, "encryption_change"),
    (0x0008_0000, "object_id_change"),
    (0x0010_0000, "reparse_point_change"),
    (0x0020_0000, "stream_change"),
    (0x0040_0000, "transacted_change"),
    (0x0080_0000, "integrity_change"),
];

pub const FILE_CREATE: u32 = 0x0000_0100;
pub const FILE_DELETE: u32 = 0x0000_0200;
pub const RENAME_OLD_NAME: u32 = 0x0000_1000;
pub const RENAME_NEW_NAME: u32 = 0x0000_2000;
/// What `history.usn` reports: executables appearing, disappearing, renamed.
pub const INTERESTING: u32 = FILE_CREATE | FILE_DELETE | RENAME_OLD_NAME | RENAME_NEW_NAME;

/// Names of the set reason bits (`close` is implied and left out).
pub fn reason_names(mask: u32) -> Vec<String> {
    REASONS
        .iter()
        .filter(|(bit, _)| mask & bit != 0)
        .map(|(_, name)| (*name).to_owned())
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub file_id: u64,
    pub parent_id: u64,
    pub usn: i64,
    /// FILETIME.
    pub timestamp: u64,
    pub reason: u32,
    pub name: String,
}

impl Record {
    /// An executable created, deleted or renamed.
    pub fn is_interesting(&self) -> bool {
        self.reason & INTERESTING != 0
            && has_extension(Path::new(&self.name), &EXECUTABLE_EXTENSIONS)
    }
}

fn read<const N: usize>(data: &[u8], offset: usize) -> Option<[u8; N]> {
    data.get(offset..offset.checked_add(N)?)?.try_into().ok()
}

/// `(next USN, V2 records)` of one read; records of other versions and
/// malformed ones are skipped (their count is the third value).
pub fn parse_records(buffer: &[u8]) -> Option<(i64, Vec<Record>, usize)> {
    let next = i64::from_le_bytes(read(buffer, 0)?);
    let mut records = Vec::new();
    let mut skipped = 0;
    let mut offset = 8usize;
    while offset + 8 <= buffer.len() {
        let length = u32::from_le_bytes(read(buffer, offset)?) as usize;
        if length < 8 || offset + length > buffer.len() {
            break;
        }
        let record = &buffer[offset..offset + length];
        match parse_v2(record) {
            Some(r) => records.push(r),
            None => skipped += 1,
        }
        // Records are 8-byte aligned; `length` already includes the padding.
        offset += length;
    }
    Some((next, records, skipped))
}

fn parse_v2(record: &[u8]) -> Option<Record> {
    if u16::from_le_bytes(read(record, 4)?) != 2 {
        return None;
    }
    let name_len = u16::from_le_bytes(read(record, 56)?) as usize;
    let name_off = u16::from_le_bytes(read(record, 58)?) as usize;
    let name_bytes = record.get(name_off..name_off.checked_add(name_len)?)?;
    let units: Vec<u16> = name_bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    Some(Record {
        file_id: u64::from_le_bytes(read(record, 8)?),
        parent_id: u64::from_le_bytes(read(record, 16)?),
        usn: i64::from_le_bytes(read(record, 24)?),
        timestamp: u64::from_le_bytes(read(record, 32)?),
        reason: u32::from_le_bytes(read(record, 40)?),
        name: String::from_utf16_lossy(&units),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn v2(usn: i64, unix: i64, reason: u32, parent: u64, name: &str) -> Vec<u8> {
        let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let length = (60 + name.len()).div_ceil(8) * 8;
        let mut r = vec![0u8; length];
        r[0..4].copy_from_slice(&(length as u32).to_le_bytes());
        r[4..6].copy_from_slice(&2u16.to_le_bytes());
        r[8..16].copy_from_slice(&(usn as u64 + 1000).to_le_bytes());
        r[16..24].copy_from_slice(&parent.to_le_bytes());
        r[24..32].copy_from_slice(&usn.to_le_bytes());
        r[32..40].copy_from_slice(&crate::unix_to_filetime(unix).to_le_bytes());
        r[40..44].copy_from_slice(&reason.to_le_bytes());
        r[56..58].copy_from_slice(&(name.len() as u16).to_le_bytes());
        r[58..60].copy_from_slice(&60u16.to_le_bytes());
        r[60..60 + name.len()].copy_from_slice(&name);
        r
    }

    #[test]
    fn records_reasons_and_filter() {
        let close = 0x8000_0000;
        let mut v3 = v2(9, 0, FILE_CREATE, 5, "x.exe");
        v3[4..6].copy_from_slice(&3u16.to_le_bytes());
        let buffer = [
            4096i64.to_le_bytes().to_vec(),
            v2(
                100,
                1_797_676_985,
                FILE_CREATE | 0x2 | close,
                5,
                "Loader.EXE",
            ),
            v2(200, 1_797_676_990, FILE_DELETE | close, 5, "notes.txt"),
            v2(300, 1_797_676_999, 0x2 | close, 5, "game.dll"),
            v3,
        ]
        .concat();
        let (next, records, skipped) = parse_records(&buffer).unwrap();
        assert_eq!((next, records.len(), skipped), (4096, 3, 1));
        assert_eq!(records[0].name, "Loader.EXE");
        assert_eq!(records[0].parent_id, 5);
        assert_eq!(
            crate::filetime_to_unix(records[0].timestamp),
            Some(1_797_676_985)
        );
        let interesting: Vec<_> = records
            .iter()
            .filter(|r| r.is_interesting())
            .map(|r| r.usn)
            .collect();
        assert_eq!(
            interesting,
            [100],
            "an executable created; not a text file, not a mere write"
        );
        assert_eq!(
            reason_names(records[0].reason),
            ["data_extend", "file_create"]
        );
    }

    #[test]
    fn truncated_buffers_do_not_panic() {
        let buffer = [
            8i64.to_le_bytes().to_vec(),
            v2(1, 0, FILE_CREATE, 1, "a.exe"),
        ]
        .concat();
        for len in 0..buffer.len() {
            let _ = parse_records(&buffer[..len]);
        }
        let mut lying = buffer.clone();
        lying[8..12].copy_from_slice(&10_000u32.to_le_bytes());
        assert_eq!(parse_records(&lying).unwrap().1.len(), 0);
    }
}
