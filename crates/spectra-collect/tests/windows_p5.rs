//! P5 collectors on a real Windows machine. Run them twice: from a normal and from
//! an elevated terminal (the client always runs elevated, D11). Without elevation,
//! Prefetch, BAM, USN and the Security log must say `requires_administrator`
//! instead of pretending to be clean.

#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::time::{Duration, Instant};

use spectra_collect::win::{self, bam, defender, devices, drivers, eventlog, os, prefetch, usn};
use spectra_collect::{eventlog as events, pca, prefetch as pf, unix_now};
use spectra_protocol::report::{CheckStatus, SignatureStatus};

const DAY: i64 = 86_400;

fn since() -> i64 {
    unix_now() - 30 * DAY
}

#[test]
fn os_reports_boot_time_and_code_integrity() {
    let (info, security) = os::os_info().value;
    let boot = info.boot_time.expect("boot time");
    assert!(boot.as_str() < spectra_collect::rfc3339(unix_now()).unwrap().as_str());
    assert!(security.test_signing.is_some(), "{security:?}");
    assert!(security.kernel_debug.is_some(), "{security:?}");
    assert!(security.hvci.is_some(), "{security:?}");
}

#[test]
fn kernel_modules_and_driver_services() {
    let collected = drivers::collect();
    let entries = &collected.value;
    assert!(entries.len() > 50, "{}", entries.len());
    let kernel = entries
        .iter()
        .find(|d| d.name.eq_ignore_ascii_case("ntoskrnl.exe"))
        .expect("ntoskrnl listed");
    assert!(kernel.loaded && !kernel.file_missing);
    assert_eq!(
        kernel.image.as_ref().unwrap().signature.status,
        SignatureStatus::Valid
    );
    // Loaded and installed are joined: a boot driver has both sides.
    assert!(entries.iter().any(|d| d.loaded && d.service_name.is_some()));
    // Paths are DOS paths, not kernel paths.
    for d in entries.iter().filter_map(|d| d.image.as_ref()) {
        assert!(d.path.as_bytes().get(1) == Some(&b':'), "{}", d.path);
    }
    // A loaded driver without a file keeps its path (CPU-Z and similar tools
    // load from Windows\Temp and delete the file; so do loaders).
    for d in entries.iter().filter(|d| d.file_missing) {
        let image = d.image.as_ref().expect("path kept");
        assert!(!Path::new(&image.path).exists(), "{}", image.path);
        assert_eq!(image.signature.status, SignatureStatus::NotChecked);
        println!("loaded, file gone: {}", image.path);
    }
}

#[test]
fn prefetch_files_parse_and_offsets_are_right() {
    let folder = Path::new(&win::roots().system_root).join("Prefetch");
    let collected = pf::collect(&folder, since(), &prefetch::decompress);
    if !win::is_elevated() {
        assert_eq!(collected.status, CheckStatus::Unavailable);
        assert_eq!(collected.limitations, ["requires_administrator"]);
        return;
    }
    // A file being rewritten by Windows at this moment may fail even after the
    // retry; anything more is a parser bug.
    assert!(collected.errors.len() <= 1, "{:?}", collected.errors);
    println!(
        "prefetch: {} entries, errors {:?}, limitations {:?}",
        collected.value.len(),
        collected.errors,
        collected.limitations
    );
    if collected.value.is_empty() {
        // Windows Server (the CI runner) has Prefetch off: then the check must
        // say why, never look clean.
        let reasons = [collected.limitations.clone(), prefetch::indicators()].concat();
        assert!(
            !reasons.is_empty(),
            "no Prefetch entries and no reason given"
        );
        return;
    }
    // Every file: decompressed by Windows, parsed, and consistent with its name
    // and its own modification time (the newest run is when Windows wrote it).
    let mut checked = 0;
    for entry in std::fs::read_dir(&folder).unwrap().flatten() {
        let path = entry.path();
        if path
            .extension()
            .is_none_or(|e| !e.eq_ignore_ascii_case("pf"))
        {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        let parsed = match pf::read(&bytes, &prefetch::decompress) {
            Ok(parsed) => parsed,
            Err(e) => {
                let head: Vec<String> = bytes.iter().take(8).map(|b| format!("{b:02X}")).collect();
                println!(
                    "not parsed: {} ({e}), {} bytes, head {}",
                    path.display(),
                    bytes.len(),
                    head.join(" ")
                );
                continue;
            }
        };
        let name = path.file_stem().unwrap().to_string_lossy().to_uppercase();
        let expected = format!(
            "{}-{:08X}",
            parsed.executable.to_uppercase(),
            parsed.path_hash
        );
        assert_eq!(name, expected, "name and hash from the header");
        assert!(
            parsed.run_count >= 1,
            "{name}: run count {}",
            parsed.run_count
        );
        let modified = entry
            .metadata()
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let newest = parsed.last_runs.first().copied().unwrap();
        assert!(
            (modified - newest).abs() < 15 * 60,
            "{name}: newest run {newest} vs file time {modified}"
        );
        checked += 1;
    }
    assert!(checked > 0);
}

#[test]
fn bam_reads_the_players_hive() {
    let player = win::identity::elevation().value.interactive_sid;
    let collected = bam::collect(player.as_deref(), since(), &win::roots());
    if !win::is_elevated() {
        assert_eq!(collected.status, CheckStatus::Unavailable);
        assert_eq!(collected.limitations, ["requires_administrator"]);
        return;
    }
    assert_eq!(collected.status, CheckStatus::Completed, "{collected:?}");
    assert!(!collected.value.is_empty());
    // Paths on mounted volumes become DOS paths. A volume without a drive
    // letter keeps its kernel name (seen on the CI runner: a build-time volume).
    let roots = win::roots();
    for entry in &collected.value {
        let dos = entry.path.as_bytes().get(1) == Some(&b':');
        // `\Device\HarddiskVolume4` of `\Device\HarddiskVolume4\temp\x.exe`.
        let device = entry.path.strip_prefix(r"\Device\").map(|rest| {
            let end = r"\Device\".len() + rest.find('\\').unwrap_or(rest.len());
            &entry.path[..end]
        });
        let unmounted = device.is_some_and(|device| {
            !roots
                .devices
                .iter()
                .any(|(known, _)| known.eq_ignore_ascii_case(device))
        });
        assert!(dos || unmounted, "{}", entry.path);
    }
}

#[test]
fn pca_record_reads_without_elevation() {
    let root = win::roots().system_root;
    let collected = pca::collect(Path::new(&root), since());
    if !pca::record_path(Path::new(&root)).exists() {
        assert_eq!(collected.status, CheckStatus::Unavailable);
        return;
    }
    assert_eq!(collected.status, CheckStatus::Completed);
    assert!(collected.value.iter().all(|e| e.last_run.ends_with('Z')));
}

#[test]
fn usn_journal_of_fixed_volumes() {
    let deadline = Instant::now() + Duration::from_secs(120);
    let collected = usn::collect(since(), 30, deadline);
    if !win::is_elevated() {
        assert_eq!(collected.status, CheckStatus::Unavailable);
        assert_eq!(collected.limitations, ["requires_administrator"]);
        return;
    }
    let (journals, entries) = &collected.value;
    let system_drive = std::env::var("SystemDrive").unwrap();
    let system = journals
        .iter()
        .find(|j| j.volume.eq_ignore_ascii_case(&system_drive))
        .expect("system volume journal");
    assert!(system.journal_id.parse::<u64>().unwrap() > 0);
    assert!(system.oldest_record_at.is_some());
    let coverage = collected.coverage.as_ref().unwrap();
    assert!(coverage.from.is_some() && coverage.to.is_some());
    for entry in entries {
        assert!(!entry.reasons.is_empty());
        assert!(entry.usn.parse::<i64>().is_ok());
        assert!(entry.path.contains('\\'), "{}", entry.path);
    }
    println!(
        "usn: {} entries, {:?}",
        entries.len(),
        collected.limitations
    );
}

#[test]
fn event_logs_need_elevation_only_for_security() {
    let roots = win::roots();
    let history = eventlog::collect(&events::HISTORY, 30, since(), &roots);
    let denied = history
        .limitations
        .iter()
        .any(|l| l == "security_log_requires_administrator");
    assert_eq!(denied, !win::is_elevated(), "{:?}", history.limitations);
    assert!(history.coverage.is_some());
    for event in &history.value {
        assert!(event.time.ends_with('Z') && !event.summary.is_empty());
        assert!(matches!(event.event_id, 1102 | 104 | 7045));
    }
    let ci = eventlog::collect(&events::CODE_INTEGRITY, 30, since(), &roots);
    assert_ne!(ci.status, CheckStatus::Failed, "{:?}", ci.errors);
}

#[test]
fn devices_and_defender() {
    let collected = devices::collect();
    let all = &collected.value;
    assert!(
        all.iter()
            .any(|d| d.class == "pci" && d.vendor_id.is_some())
    );
    for d in all.iter().filter(|d| d.class != "pci") {
        let last = d.instance_id.rsplit('\\').next().unwrap();
        assert!(
            last.contains('&') || last == "[serial]",
            "serial not removed: {}",
            d.instance_id
        );
    }
    let info = defender::collect();
    assert!(
        info.limitations
            .contains(&"realtime_state_from_registry".into())
    );
    let elevated = win::is_elevated();
    println!(
        "defender: realtime {:?}, exclusions accessible {} (elevated {elevated})",
        info.value.realtime_protection, info.value.exclusions_accessible
    );
}
