//! SPECTRA client core (phases P3, P6): everything between "we know the session
//! source" and "the session ended", without UI and WebRTC. The collectors live in
//! `spectra-collect` and the rule engine in `spectra-rules`; [`scan`] runs both.
//!
//! Flow (DESIGN §8): [`session::resolve`] → consent (UI) → [`session::claim`] →
//! [`session::ActiveSession`] (heartbeat, control events, scan via [`scan`],
//! report via [`report`], chat, end).

pub mod analysis;
pub mod api;
pub mod checks;
pub mod display;
pub mod error;
pub mod media;
pub mod report;
pub mod retry;
pub mod scan;
pub mod session;
pub mod sse;

pub use api::{ApiClient, ClientConfig};
pub use error::CoreError;

/// Wall-clock unix seconds of this machine (may be wrong; see `ApiClient::server_now`).
pub(crate) fn local_unix_now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

/// RFC 3339 UTC timestamp for documents we produce.
pub fn rfc3339_now() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

/// Random bytes from the OS. Callers that need them for security propagate the error.
pub(crate) fn random_bytes<const N: usize>() -> Result<[u8; N], getrandom::Error> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes)?;
    Ok(bytes)
}
