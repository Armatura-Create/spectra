//! Source-level guards for invariants that are hard to observe at run time
//! (a handle may live for microseconds). Runs on every OS.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

fn all_sources() -> Vec<(PathBuf, String)> {
    let mut files = Vec::new();
    sources(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    assert!(!files.is_empty());
    files
        .into_iter()
        .map(|p| {
            let text = std::fs::read_to_string(&p).unwrap();
            (p, text)
        })
        .collect()
}

/// `PROCESS_*` identifiers used in the code (access rights and flags).
fn process_tokens(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find("PROCESS_") {
        let token: String = rest[i..]
            .chars()
            .take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '_')
            .collect();
        tokens.push(token);
        rest = &rest[i + "PROCESS_".len()..];
    }
    tokens
}

/// D12/D23: processes are opened only through `win::open_limited`, only with
/// `PROCESS_QUERY_LIMITED_INFORMATION`, and nothing reads another process's memory.
#[test]
fn only_limited_process_access() {
    const ALLOWED: [&str; 2] = ["PROCESS_QUERY_LIMITED_INFORMATION", "PROCESS_NAME_WIN32"];
    const FORBIDDEN: [&str; 7] = [
        "ReadProcessMemory",
        "WriteProcessMemory",
        "VirtualQueryEx",
        "EnumProcessModules",
        "Module32First",
        "TH32CS_SNAPMODULE",
        "DuplicateHandle",
    ];
    for (path, text) in all_sources() {
        let name = path.display().to_string();
        for token in process_tokens(&text) {
            assert!(
                ALLOWED.contains(&token.as_str()),
                "{name}: forbidden access right {token}"
            );
        }
        for word in FORBIDDEN {
            assert!(!text.contains(word), "{name}: uses {word}");
        }
        if text.contains("OpenProcess(") {
            assert!(
                path.ends_with(Path::new("win").join("mod.rs")),
                "{name}: OpenProcess outside win::open_limited"
            );
        }
    }
}

#[test]
fn unsafe_only_in_the_win_module() {
    for (path, text) in all_sources() {
        let in_win = path.components().any(|c| c.as_os_str() == "win");
        if !in_win {
            assert!(
                !text.contains("unsafe {") && !text.contains("unsafe fn"),
                "{}: unsafe outside win/",
                path.display()
            );
        }
    }
}

/// AGENTS.md §4.5: nothing is written to the registry. Keys are opened with
/// `windows_registry::Key::open` (KEY_READ) and never created, changed or deleted.
#[test]
fn registry_is_read_only() {
    const FORBIDDEN: [&str; 16] = [
        "RegSetValue",
        "RegSetKeyValue",
        "RegCreateKey",
        "RegDeleteKey",
        "RegDeleteValue",
        "RegDeleteTree",
        "KEY_WRITE",
        "KEY_ALL_ACCESS",
        "KEY_SET_VALUE",
        "KEY_CREATE_SUB_KEY",
        ".set_u32(",
        ".set_u64(",
        ".set_string(",
        ".set_value(",
        ".remove_tree(",
        ".remove_value(",
    ];
    for (path, text) in all_sources() {
        for word in FORBIDDEN {
            assert!(!text.contains(word), "{}: uses {word}", path.display());
        }
        // `Key::create` opens with write access; `options()` could ask for it.
        for line in text.lines().filter(|l| {
            l.contains("windows_registry") || l.contains("_MACHINE") || l.contains("USERS")
        }) {
            assert!(
                !line.contains(".create(") && !line.contains(".options("),
                "{}: registry key opened for writing: {line}",
                path.display()
            );
        }
    }
}
