//! File metadata for the report (`FileMeta`, DESIGN §11.4) and bounded reads.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

use sha2::{Digest, Sha256};
use spectra_protocol::report::{FileMeta, HashSkip, SignatureInfo, SignatureKind, SignatureStatus};

/// Files larger than this are not hashed (DESIGN §9.4).
pub const MAX_HASH_BYTES: u64 = 256 * 1024 * 1024;

/// Executable types kept in inventories (DESIGN §9.7).
pub const EXECUTABLE_EXTENSIONS: [&str; 14] = [
    "exe", "dll", "sys", "scr", "com", "bat", "cmd", "ps1", "vbs", "js", "ahk", "lua", "jar", "py",
];

/// Case-insensitive extension check (Windows paths).
pub fn has_extension(path: &Path, extensions: &[&str]) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| extensions.iter().any(|x| x.eq_ignore_ascii_case(e)))
}

/// Which parts of [`FileMeta`] to collect (probes ask for parts, D6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileParts {
    /// Size, timestamps and PE version info.
    pub metadata: bool,
    pub sha256: bool,
    pub signature: bool,
}

impl FileParts {
    pub const ALL: Self = Self {
        metadata: true,
        sha256: true,
        signature: true,
    };
}

/// Metadata, SHA-256 (bounded) and, on Windows, Authenticode and version info.
pub fn file_meta(path: &Path) -> FileMeta {
    file_meta_parts(path, FileParts::ALL)
}

/// [`file_meta`] limited to `parts`; what was not asked for stays empty
/// (`signature.status = not_checked`).
pub fn file_meta_parts(path: &Path, parts: FileParts) -> FileMeta {
    let display = path.display().to_string();
    let signature = |path| {
        if parts.signature {
            signature(path)
        } else {
            not_checked()
        }
    };
    let metadata = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) => {
            return FileMeta {
                path: display,
                size: None,
                created: None,
                modified: None,
                sha256: None,
                sha256_skipped: parts.sha256.then(|| skip_reason(&e)),
                signature: signature(path),
                version_info: None,
            };
        }
    };
    let (sha256, sha256_skipped) = if !parts.sha256 {
        (None, None)
    } else if metadata.len() > MAX_HASH_BYTES {
        (None, Some(HashSkip::TooLarge))
    } else {
        match sha256_file(path) {
            Ok(hash) => (Some(hash), None),
            Err(e) => (None, Some(skip_reason(&e))),
        }
    };
    let with_metadata = parts.metadata;
    FileMeta {
        path: display,
        size: with_metadata.then_some(metadata.len()),
        created: with_metadata
            .then(|| metadata.created().ok().and_then(crate::rfc3339_system))
            .flatten(),
        modified: with_metadata
            .then(|| metadata.modified().ok().and_then(crate::rfc3339_system))
            .flatten(),
        sha256,
        sha256_skipped,
        signature: signature(path),
        version_info: with_metadata.then(|| version_info(path)).flatten(),
    }
}

/// Signature state for a file whose signature was not checked.
pub fn not_checked() -> SignatureInfo {
    SignatureInfo {
        status: SignatureStatus::NotChecked,
        kind: SignatureKind::None,
        signer: None,
        issuer: None,
        signed_at: None,
    }
}

fn skip_reason(e: &io::Error) -> HashSkip {
    if e.kind() == io::ErrorKind::PermissionDenied {
        HashSkip::AccessDenied
    } else {
        HashSkip::Error
    }
}

/// Streaming SHA-256, lower-case hex.
pub fn sha256_file(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

/// Reads at most `max` bytes as (lossy) UTF-8; `true` if the file was longer.
pub fn read_limited(path: &Path, max: usize) -> io::Result<(String, bool)> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)?;
    let truncated = bytes.len() > max;
    bytes.truncate(max);
    Ok((String::from_utf8_lossy(&bytes).into_owned(), truncated))
}

/// Reads the last `max` bytes (for files that are appended to) as lossy UTF-8,
/// starting at a line boundary; `true` if the beginning of the file was skipped.
pub fn read_tail(path: &Path, max: usize) -> io::Result<(String, bool)> {
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    let cut = len > max as u64;
    if cut {
        file.seek(SeekFrom::Start(len - max as u64))?;
    }
    let mut bytes = Vec::new();
    file.take(max as u64).read_to_end(&mut bytes)?;
    let start = if cut {
        // The first line is partial: drop it.
        bytes
            .iter()
            .position(|&b| b == b'\n')
            .map_or(bytes.len(), |i| i + 1)
    } else {
        0
    };
    Ok((String::from_utf8_lossy(&bytes[start..]).into_owned(), cut))
}

/// Up to `count` UTF-16 units of `block` from byte `offset`, fewer if the block ends
/// first. Files state the length of their version strings themselves, and a broken or
/// packed one states more than it has.
#[cfg(any(windows, test))]
pub(crate) fn wide_units(block: &[u8], offset: usize, count: usize) -> Vec<u16> {
    block
        .get(offset..)
        .unwrap_or_default()
        .as_chunks::<2>()
        .0
        .iter()
        .take(count)
        .map(|unit| u16::from_le_bytes(*unit))
        .collect()
}

#[cfg(windows)]
fn signature(path: &Path) -> SignatureInfo {
    crate::win::signature::verify(path)
}

#[cfg(windows)]
fn version_info(path: &Path) -> Option<spectra_protocol::report::VersionInfo> {
    crate::win::signature::version_info(path)
}

/// Authenticode exists only on Windows.
#[cfg(not(windows))]
fn signature(_path: &Path) -> SignatureInfo {
    not_checked()
}

#[cfg(not(windows))]
fn version_info(_path: &Path) -> Option<spectra_protocol::report::VersionInfo> {
    None
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::path::PathBuf;

    /// A fresh directory under the OS temp dir, removed on drop.
    pub struct TempDir(pub PathBuf);

    impl TempDir {
        pub fn new(tag: &str) -> Self {
            let unique = format!(
                "spectra-{tag}-{}-{:?}",
                std::process::id(),
                std::time::SystemTime::now()
            );
            let path = std::env::temp_dir().join(unique.replace([':', ' ', '.'], "_"));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        pub fn write(&self, relative: &str, content: &[u8]) -> PathBuf {
            let path = self.0.join(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, content).unwrap();
            path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_stated_length_never_reads_past_the_block() {
        let block = [b'a', 0, b'b', 0, b'c'];
        assert_eq!(wide_units(&block, 0, 1), [97]);
        assert_eq!(wide_units(&block, 0, 256), [97, 98]);
        assert_eq!(wide_units(&block, 2, 256), [98]);
        assert!(wide_units(&block, 5, 256).is_empty());
        assert!(wide_units(&block, usize::MAX, 256).is_empty());
    }

    #[test]
    fn meta_hash_and_missing_files() {
        let dir = TempDir::new("files");
        let file = dir.write("a.dll", b"abc");
        let meta = file_meta(&file);
        assert_eq!(meta.size, Some(3));
        assert_eq!(
            meta.sha256.as_deref(),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        assert!(meta.modified.is_some());

        let missing = file_meta(&dir.0.join("nope.dll"));
        assert_eq!(missing.size, None);
        assert_eq!(missing.sha256_skipped, Some(HashSkip::Error));
    }

    #[test]
    fn bounded_reads_and_extensions() {
        let dir = TempDir::new("read");
        let file = dir.write("x.cfg", b"0123456789");
        assert_eq!(read_limited(&file, 4).unwrap(), ("0123".into(), true));
        assert_eq!(
            read_limited(&file, 10).unwrap(),
            ("0123456789".into(), false)
        );
        assert!(has_extension(
            Path::new("C:\\a\\B.DLL"),
            &EXECUTABLE_EXTENSIONS
        ));
        assert!(!has_extension(Path::new("a.txt"), &EXECUTABLE_EXTENSIONS));
    }

    #[test]
    fn tail_reads_start_at_a_line_boundary() {
        let dir = TempDir::new("tail");
        let file = dir.write("log.cfg", b"first line\nsecond\nthird\n");
        assert_eq!(
            read_tail(&file, 100).unwrap(),
            (
                String::from_utf8_lossy(b"first line\nsecond\nthird\n").into_owned(),
                false
            )
        );
        // The last 10 bytes are "ond\nthird\n": the partial "ond" line is dropped.
        assert_eq!(read_tail(&file, 10).unwrap(), ("third\n".into(), true));
        assert_eq!(read_tail(&file, 3).unwrap(), (String::new(), true));
    }
}
