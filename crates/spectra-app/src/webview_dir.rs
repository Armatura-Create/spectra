//! The WebView2 user data folder (NFR-02, DESIGN §13.5): the only thing SPECTRA
//! writes to disk. `%TEMP%\spectra-webview-<pid>-<nanos>`, created at start,
//! removed at exit; folders left by a crashed run are removed at the next start.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const PREFIX: &str = "spectra-webview-";

/// A new folder under `temp` for this process.
pub fn create(temp: &Path) -> std::io::Result<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = temp.join(format!("{PREFIX}{}-{nanos}", std::process::id()));
    std::fs::create_dir(&dir)?;
    Ok(dir)
}

/// The process id in a folder name of ours.
fn owner(name: &str) -> Option<u32> {
    name.strip_prefix(PREFIX)?.split('-').next()?.parse().ok()
}

/// Removes folders of ours whose process is gone (`alive(pid)` is false).
/// A folder of a running SPECTRA is left alone. Returns how many were removed.
pub fn cleanup_stale(temp: &Path, alive: impl Fn(u32) -> bool) -> usize {
    let Ok(entries) = std::fs::read_dir(temp) else {
        return 0;
    };
    entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter(|e| {
            let name = e.file_name();
            owner(&name.to_string_lossy())
                .is_some_and(|pid| pid != std::process::id() && !alive(pid))
        })
        .filter(|e| std::fs::remove_dir_all(e.path()).is_ok())
        .count()
}

/// Removes `dir`, retrying while WebView2's processes still hold files.
/// `true` if it is gone.
pub fn remove(dir: &Path, timeout: Duration) -> bool {
    let started = Instant::now();
    loop {
        if std::fs::remove_dir_all(dir).is_ok() || !dir.exists() {
            return true;
        }
        if started.elapsed() >= timeout {
            return false;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Temp(PathBuf);

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn temp() -> Temp {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("spectra-app-test-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Temp(dir)
    }

    #[test]
    fn folders_are_created_and_removed() {
        let base = temp();
        let dir = create(&base.0).unwrap();
        assert!(
            dir.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(PREFIX)
        );
        assert_eq!(
            owner(&dir.file_name().unwrap().to_string_lossy()),
            Some(std::process::id())
        );
        std::fs::write(dir.join("Local State"), b"{}").unwrap();
        assert!(remove(&dir, Duration::from_secs(1)));
        assert!(!dir.exists());
        assert!(remove(&dir, Duration::ZERO), "already gone is fine");
    }

    #[test]
    fn only_folders_of_dead_processes_are_cleaned() {
        let base = temp();
        for name in [
            "spectra-webview-111-1",
            "spectra-webview-222-1",
            "spectra-webview-oops",
            "spectra-mock-ca",
            "unrelated",
        ] {
            std::fs::create_dir(base.0.join(name)).unwrap();
        }
        let mine = create(&base.0).unwrap();
        let removed = cleanup_stale(&base.0, |pid| pid == 222);
        assert_eq!(removed, 1);
        assert!(
            !base.0.join("spectra-webview-111-1").exists(),
            "dead process"
        );
        assert!(
            base.0.join("spectra-webview-222-1").exists(),
            "still running"
        );
        assert!(
            base.0.join("spectra-webview-oops").exists(),
            "not ours by name"
        );
        assert!(base.0.join("unrelated").exists());
        assert!(mine.exists(), "this process's own folder");
    }
}
