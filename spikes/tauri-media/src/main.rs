//! P0 spike (throwaway, docs/PHASES.md): media in an elevated Tauri 2 / WebView2 app.
//!
//! Everything the page observes is appended to `spike-log.jsonl` next to the exe.
//! The page never talks to the network itself: WHIP/WHEP signalling goes through
//! the `negotiate`/`hangup` commands, as planned for the client (DESIGN §7.4).

#![windows_subsystem = "windows"]

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use tauri::{Manager, RunEvent, State, WebviewUrl, WebviewWindowBuilder};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
/// Only the local MediaMTX of the spike may be called.
const ALLOWED_ORIGINS: [&str; 2] = ["http://127.0.0.1:8889/", "http://127.0.0.1:9997/"];

struct Log {
    file: Mutex<File>,
    started: Instant,
}

impl Log {
    fn write(&self, kind: &str, data: Value) {
        let line = json!({ "t_ms": self.started.elapsed().as_millis() as u64, "kind": kind, "data": data });
        if let Ok(mut file) = self.file.lock() {
            let _ = writeln!(file, "{line}");
            let _ = file.flush();
        }
    }
}

struct DataDir(PathBuf);

fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(PathBuf::from))
        .unwrap_or_else(std::env::temp_dir)
}

fn run(program: &str, args: &[&str]) -> String {
    std::process::Command::new(program)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_else(|e| format!("error: {e}"))
}

fn check_url(url: &str) -> Result<(), String> {
    if ALLOWED_ORIGINS.iter().any(|o| url.starts_with(o)) {
        Ok(())
    } else {
        Err(format!("not a local MediaMTX URL: {url}"))
    }
}

/// HTTP with a hard timeout: a stuck media server must not hang the page.
fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(10)))
        .build()
        .into()
}

#[tauri::command]
fn log(log: State<'_, Log>, kind: String, data: Value) {
    log.write(&kind, data);
}

#[derive(serde::Serialize)]
struct Answer {
    status: u16,
    location: Option<String>,
    sdp: String,
}

/// WHIP/WHEP offer → answer, done by Rust (the page has no network access).
#[tauri::command]
async fn negotiate(url: String, sdp: String) -> Result<Answer, String> {
    check_url(&url)?;
    tauri::async_runtime::spawn_blocking(move || {
        let mut response = agent()
            .post(&url)
            .header("Content-Type", "application/sdp")
            .send(sdp)
            .map_err(|e| e.to_string())?;
        let status = response.status().as_u16();
        let location = response
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let sdp = response
            .body_mut()
            .read_to_string()
            .map_err(|e| e.to_string())?;
        Ok(Answer {
            status,
            location,
            sdp,
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn hangup(url: String) -> Result<u16, String> {
    check_url(&url)?;
    tauri::async_runtime::spawn_blocking(move || {
        agent()
            .delete(&url)
            .call()
            .map(|r| r.status().as_u16())
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

/// GET on the MediaMTX control API (track list of a path).
#[tauri::command]
async fn mtx_api(path: String) -> Result<Value, String> {
    let url = format!("http://127.0.0.1:9997{path}");
    tauri::async_runtime::spawn_blocking(move || {
        let mut response = agent().get(&url).call().map_err(|e| e.to_string())?;
        let text = response
            .body_mut()
            .read_to_string()
            .map_err(|e| e.to_string())?;
        serde_json::from_str(&text).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

/// NFR-02: the WebView2 folder must be gone after exit. Tries for up to 15 s.
fn remove_data_dir(log: &Log, dir: &PathBuf) {
    let started = Instant::now();
    let mut attempts = 0;
    loop {
        attempts += 1;
        match fs::remove_dir_all(dir) {
            Ok(()) => {
                log.write(
                    "exit_cleanup",
                    json!({ "removed": true, "attempts": attempts, "elapsed_ms": started.elapsed().as_millis() as u64 }),
                );
                return;
            }
            Err(e) if !dir.exists() => {
                log.write(
                    "exit_cleanup",
                    json!({ "removed": true, "note": e.to_string() }),
                );
                return;
            }
            Err(e) if started.elapsed() > Duration::from_secs(15) => {
                let left: Vec<String> = walk(dir).into_iter().take(20).collect();
                log.write(
                    "exit_cleanup",
                    json!({ "removed": false, "attempts": attempts, "error": e.to_string(), "left": left }),
                );
                return;
            }
            Err(_) => std::thread::sleep(Duration::from_millis(250)),
        }
    }
}

fn walk(dir: &PathBuf) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![dir.clone()];
    while let Some(d) = stack.pop() {
        for entry in fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                out.push(p.display().to_string());
            }
        }
    }
    out
}

fn main() {
    let log_path = exe_dir().join("spike-log.jsonl");
    let file = match OpenOptions::new().create(true).append(true).open(&log_path) {
        Ok(f) => f,
        Err(_) => return,
    };
    let logger = Log {
        file: Mutex::new(file),
        started: Instant::now(),
    };
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let data_dir =
        std::env::temp_dir().join(format!("spectra-spike-{}-{nanos}", std::process::id()));

    let groups = run("whoami", &["/groups", "/fo", "csv", "/nh"]);
    logger.write(
        "start",
        json!({
            "current_exe": std::env::current_exe().map(|p| p.display().to_string()).ok(),
            "args": std::env::args().collect::<Vec<_>>(),
            "user": run("whoami", &["/user", "/fo", "csv", "/nh"]),
            "high_integrity": groups.contains("S-1-16-12288"),
            "webview2_version": tauri::webview_version().ok(),
            "data_dir": data_dir.display().to_string(),
            "temp": std::env::temp_dir().display().to_string(),
        }),
    );

    let app = tauri::Builder::default()
        .manage(logger)
        .manage(DataDir(data_dir.clone()))
        .invoke_handler(tauri::generate_handler![log, negotiate, hangup, mtx_api])
        .setup(move |app| {
            WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
                .title("SPECTRA — P0 spike")
                .inner_size(1180.0, 900.0)
                .data_directory(data_dir)
                // Dev only: lets Chromium use 127.0.0.1 ICE candidates, so the local
                // MediaMTX needs no LAN port. Custom args replace the Tauri defaults,
                // which are therefore repeated here.
                .additional_browser_args(
                    "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection --allow-loopback-in-peer-connection",
                )
                .build()?;
            Ok(())
        })
        .build(tauri::generate_context!());
    let app = match app {
        Ok(app) => app,
        Err(e) => {
            if let Ok(mut f) = OpenOptions::new().append(true).open(&log_path) {
                let _ = writeln!(
                    f,
                    "{}",
                    json!({ "kind": "build_error", "data": e.to_string() })
                );
            }
            return;
        }
    };
    app.run(|handle, event| {
        if let RunEvent::Exit = event {
            let log = handle.state::<Log>();
            let dir = handle.state::<DataDir>();
            log.write("exit", json!({ "data_dir_exists": dir.0.exists() }));
            remove_data_dir(&log, &dir.0);
        }
    });
}
