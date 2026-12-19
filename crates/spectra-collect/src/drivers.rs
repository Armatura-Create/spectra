//! `drivers` (DESIGN §9.6): loaded kernel modules and installed driver services,
//! joined by image path. The module list and the services come from `win::drivers`.

use std::collections::BTreeMap;
use std::path::Path;

use spectra_protocol::report::{DriverEntry, FileMeta};

pub const MAX_DRIVERS: usize = 2048;

/// A driver service (`Services\<name>`, Type 1 kernel or 2 file system).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Service {
    pub name: String,
    /// DOS path of `ImagePath` (default `System32\drivers\<name>.sys`).
    pub image: String,
    pub start: Option<u32>,
}

/// `Start` value of a service.
pub fn start_type(start: u32) -> &'static str {
    match start {
        0 => "boot",
        1 => "system",
        2 => "auto",
        3 => "demand",
        4 => "disabled",
        _ => "unknown",
    }
}

/// Joins loaded modules (DOS paths) and services by path, case-insensitively.
/// `meta` gives the file's metadata; `exists` tells whether it is on disk.
/// `image` is always filled: for a missing file it still carries the path
/// (loaders delete their driver after loading it; where it was matters).
/// Sorted by path; returns `(entries, truncated)`.
pub fn join(
    loaded: &[String],
    services: &[Service],
    meta: &dyn Fn(&Path) -> FileMeta,
    exists: &dyn Fn(&Path) -> bool,
) -> (Vec<DriverEntry>, bool) {
    // path (lower case) → (path, loaded, service)
    let mut by_path: BTreeMap<String, (String, bool, Option<&Service>)> = BTreeMap::new();
    for path in loaded {
        by_path
            .entry(path.to_lowercase())
            .or_insert_with(|| (path.clone(), true, None))
            .1 = true;
    }
    for service in services {
        let slot = by_path
            .entry(service.image.to_lowercase())
            .or_insert_with(|| (service.image.clone(), false, None));
        slot.2.get_or_insert(service);
    }
    let truncated = by_path.len() > MAX_DRIVERS;
    let entries = by_path
        .into_values()
        .take(MAX_DRIVERS)
        .map(|(path, loaded, service)| {
            let file = Path::new(&path);
            let on_disk = exists(file);
            // The last component of a Windows path, on any OS (`Path` splits on
            // `\` only on Windows; the parsing must not depend on the build).
            let name = path.rsplit(['\\', '/']).next().unwrap_or_default();
            DriverEntry {
                name: if name.is_empty() {
                    path.clone()
                } else {
                    name.to_owned()
                },
                loaded,
                service_name: service.map(|s| s.name.clone()),
                start_type: service
                    .and_then(|s| s.start)
                    .map(|s| start_type(s).to_owned()),
                image: Some(meta(file)),
                file_missing: loaded && !on_disk,
            }
        })
        .collect();
    (entries, truncated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use spectra_protocol::report::{SignatureInfo, SignatureKind, SignatureStatus};

    fn meta(path: &Path) -> FileMeta {
        FileMeta {
            path: path.display().to_string(),
            size: Some(1),
            created: None,
            modified: None,
            sha256: None,
            sha256_skipped: None,
            signature: SignatureInfo {
                status: SignatureStatus::Valid,
                kind: SignatureKind::Catalog,
                signer: None,
                issuer: None,
                signed_at: None,
            },
            version_info: None,
        }
    }

    #[test]
    fn loaded_and_installed_drivers_are_joined() {
        let loaded = vec![
            r"C:\Windows\System32\drivers\ACPI.sys".to_owned(),
            r"C:\Users\p\AppData\Local\Temp\gone.sys".to_owned(),
        ];
        let services = vec![
            Service {
                name: "ACPI".into(),
                image: r"C:\Windows\System32\drivers\acpi.sys".into(),
                start: Some(0),
            },
            Service {
                name: "Idle".into(),
                image: r"C:\Windows\System32\drivers\idle.sys".into(),
                start: Some(4),
            },
        ];
        let exists = |p: &Path| !p.to_string_lossy().contains("gone");
        let (entries, truncated) = join(&loaded, &services, &meta, &exists);
        assert!(!truncated);
        let summary: Vec<_> = entries
            .iter()
            .map(|e| {
                (
                    e.name.as_str(),
                    e.loaded,
                    e.service_name.as_deref(),
                    e.start_type.as_deref(),
                    e.file_missing,
                    e.image.is_some(),
                )
            })
            .collect();
        assert_eq!(
            summary,
            [
                ("gone.sys", true, None, None, true, true),
                ("ACPI.sys", true, Some("ACPI"), Some("boot"), false, true),
                (
                    "idle.sys",
                    false,
                    Some("Idle"),
                    Some("disabled"),
                    false,
                    true
                ),
            ]
        );
    }
}
