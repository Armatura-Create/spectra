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
