//! `system.identity` (DESIGN §7.1, §9.2): whose profile we read, and Steam identity.
//!
//! With `requireAdministrator` (D11) UAC may be approved with *another* account's
//! credentials; then HKCU/%APPDATA% of this process belong to that admin, not the
//! player. The player is the owner of `explorer.exe` in our session; all user
//! reads go through `HKU\<player SID>`.

use std::mem::size_of;
use std::path::PathBuf;

use spectra_protocol::report::{Elevation, ElevationMode, SteamIdentity};
use windows::Win32::Foundation::{HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, OpenProcess, OpenProcessToken,
    PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::core::PWSTR;
use windows_registry::{CURRENT_USER, USERS};

use super::OwnedHandle;
use crate::files::read_limited;
use crate::{Collected, steam};

/// String SID of the user owning `process` (opened with at least QUERY_LIMITED).
pub(crate) fn token_user_sid(process: HANDLE) -> windows::core::Result<String> {
    let mut token = HANDLE::default();
    // SAFETY: `process` is a valid process handle; `token` is a valid out pointer.
    unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token)? };
    let token = OwnedHandle(token);

    let mut needed = 0u32;
    // SAFETY: size query with no buffer; the call fails with "insufficient buffer"
    // and writes the required size to `needed`, which is all we use.
    let _ = unsafe { GetTokenInformation(token.0, TokenUser, None, 0, &mut needed) };
    // u64 storage keeps TOKEN_USER (which holds a pointer) correctly aligned.
    let mut buffer = vec![
        0u64;
        (needed as usize)
            .div_ceil(8)
            .max(size_of::<TOKEN_USER>().div_ceil(8))
    ];
    let length = u32::try_from(buffer.len() * 8).unwrap_or(u32::MAX);
    // SAFETY: `buffer` is writable for `length` bytes and 8-byte aligned.
    unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            Some(buffer.as_mut_ptr().cast()),
            length,
            &mut needed,
        )?
    };
    // SAFETY: on success the buffer starts with an initialised TOKEN_USER whose SID
    // points into the same buffer, which outlives this use.
    let sid = unsafe { (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid };

    let mut text = PWSTR::null();
    // SAFETY: `sid` is valid (see above); `text` receives a LocalAlloc'ed string.
    unsafe { ConvertSidToStringSidW(sid, &mut text)? };
    // SAFETY: `text` is a valid NUL-terminated string from the call above.
    let result = unsafe { text.to_string() }.map_err(|_| windows::core::Error::empty());
    // SAFETY: frees the LocalAlloc'ed string exactly once.
    unsafe { LocalFree(Some(HLOCAL(text.0.cast()))) };
    result
}

/// Elevation mode and the interactive player's SID.
pub fn elevation() -> Collected<Elevation> {
    // SAFETY: pseudo-handle of the current process; always valid, never closed.
    let current = unsafe { GetCurrentProcess() };
    let process_sid = token_user_sid(current).ok();
    let interactive_sid = interactive_user_sid();
    let mode = match (&process_sid, &interactive_sid) {
        (Some(p), Some(i)) if p == i => ElevationMode::SameAccount,
        (Some(_), Some(_)) => ElevationMode::OtherAccount,
        _ => ElevationMode::Unknown,
    };
    let mut collected = Collected::completed(Elevation {
        mode,
        process_sid: process_sid.unwrap_or_default(),
        interactive_sid,
    });
    if mode == ElevationMode::Unknown {
        collected.note(
            "identity",
            "could not determine the process or interactive user SID",
        );
    }
    collected
}

/// Owner of `explorer.exe` in this process's session.
fn interactive_user_sid() -> Option<String> {
    let mut session = 0u32;
    // SAFETY: valid out pointer; our own PID.
    unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session).ok()? };
    super::process::snapshot()
        .ok()?
        .into_iter()
        .find_map(|(pid, _, name)| {
            if !name.eq_ignore_ascii_case("explorer.exe") {
                return None;
            }
            let mut process_session = 0u32;
            // SAFETY: valid out pointer.
            unsafe { ProcessIdToSessionId(pid, &mut process_session).ok()? };
            if process_session != session {
                return None;
            }
            // SAFETY: minimal access right only (D23).
            let handle = OwnedHandle(unsafe {
                OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?
            });
            token_user_sid(handle.0).ok()
        })
}

/// Steam identity from the *player's* registry hive and Steam files.
/// Returns the Steam root too (for CS2 discovery).
pub fn steam(player_sid: Option<&str>) -> Collected<(Option<SteamIdentity>, Option<PathBuf>)> {
    let (key, fallback) = match player_sid {
        Some(sid) => (USERS.open(format!(r"{sid}\Software\Valve\Steam")), false),
        None => (CURRENT_USER.open(r"Software\Valve\Steam"), true),
    };
    let Ok(key) = key else {
        return Collected::unavailable((None, None), "steam_not_installed_for_player");
    };
    let steam_root = key
        .get_string("SteamPath")
        .ok()
        .map(|p| PathBuf::from(p.replace('/', "\\")));
    let active_steamid64 = key
        .open("ActiveProcess")
        .and_then(|k| k.get_u32("ActiveUser"))
        .ok()
        .and_then(steam::steamid64_from_account_id)
        .map(|id| id.to_string());
    let running_app_id = key.get_u32("RunningAppID").ok().filter(|&id| id != 0);
    let known_accounts = steam_root
        .as_ref()
        .and_then(|root| read_limited(&root.join(r"config\loginusers.vdf"), 1024 * 1024).ok())
        .map(|(text, _)| steam::parse_login_users(&text))
        .unwrap_or_default();

    let mut collected = Collected::completed((
        Some(SteamIdentity {
            active_steamid64,
            running_app_id,
            known_accounts,
        }),
        steam_root,
    ));
    collected.limitations.push("client_self_reported".into());
    if fallback {
        collected.note(
            "identity",
            "player SID unknown; read this process's own profile",
        );
    }
    collected
}
