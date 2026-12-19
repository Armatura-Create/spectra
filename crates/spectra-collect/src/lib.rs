//! SPECTRA collectors (phases P4–P6): read-only facts about the Windows system and
//! the CS2 installation (DESIGN §9).
//!
//! Layout:
//! - platform-independent parsing and file walking (`vdf`, `steam`, `cs2`, `files`,
//!   `probes`), tested on any OS;
//! - `win`: the only place with `unsafe` and Windows API calls (`cfg(windows)`).
//!
//! Every collector returns a [`Collected`] value with an honest status: missing
//! access is `unavailable`, a partial result is `partial`, never silently "clean".

pub mod appx;
pub mod cs2;
pub mod files;
pub mod probes;
pub mod redact;
pub mod steam;
pub mod vdf;
#[cfg(windows)]
#[allow(unsafe_code)]
pub mod win;

use spectra_protocol::report::{CheckError, CheckStatus};

/// A collector's result plus what a check reports about itself.
#[derive(Debug, Clone, PartialEq)]
pub struct Collected<T> {
    pub value: T,
    pub status: CheckStatus,
    pub truncated: bool,
    pub limitations: Vec<String>,
    pub errors: Vec<CheckError>,
}

impl<T> Collected<T> {
    pub fn completed(value: T) -> Self {
        Self {
            value,
            status: CheckStatus::Completed,
            truncated: false,
            limitations: Vec::new(),
            errors: Vec::new(),
        }
    }

    pub fn unavailable(value: T, limitation: &str) -> Self {
        Self {
            status: CheckStatus::Unavailable,
            limitations: vec![limitation.into()],
            ..Self::completed(value)
        }
    }

    /// Records a non-fatal problem and downgrades `completed` to `partial`.
    pub fn note(&mut self, code: &str, message: impl Into<String>) {
        self.errors.push(CheckError {
            code: code.into(),
            message: message.into(),
        });
        if self.status == CheckStatus::Completed {
            self.status = CheckStatus::Partial;
        }
    }

    pub fn mark_truncated(&mut self) {
        self.truncated = true;
        if self.status == CheckStatus::Completed {
            self.status = CheckStatus::Partial;
        }
    }

    /// Takes over another part of the same check: its notes, truncation and
    /// status (see [`combined_status`]); returns its value.
    pub fn absorb<U>(&mut self, other: Collected<U>) -> U {
        self.status = combined_status(self.status, other.status);
        self.truncated |= other.truncated;
        self.limitations.extend(other.limitations);
        self.errors.extend(other.errors);
        other.value
    }
}

/// Status of a check made of two parts: the same status if both agree,
/// otherwise `partial` (some of it was done, some was not).
pub fn combined_status(a: CheckStatus, b: CheckStatus) -> CheckStatus {
    if a == b { a } else { CheckStatus::Partial }
}

/// Unix seconds → RFC 3339 UTC.
pub fn rfc3339(unix: i64) -> Option<String> {
    let t = time::OffsetDateTime::from_unix_timestamp(unix).ok()?;
    t.format(&time::format_description::well_known::Rfc3339)
        .ok()
}

/// `SystemTime` → RFC 3339 UTC.
pub fn rfc3339_system(t: std::time::SystemTime) -> Option<String> {
    time::OffsetDateTime::from(t)
        .format(&time::format_description::well_known::Rfc3339)
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parts_of_a_check_combine_honestly() {
        let mut whole = Collected::completed(1);
        let part = Collected::unavailable(2, "steam_not_installed_for_player");
        assert_eq!(whole.absorb(part), 2);
        assert_eq!(whole.status, CheckStatus::Partial);
        assert_eq!(whole.limitations, ["steam_not_installed_for_player"]);

        let mut both = Collected::unavailable((), "a");
        both.absorb(Collected::unavailable((), "b"));
        assert_eq!(both.status, CheckStatus::Unavailable);
        assert_eq!(
            combined_status(CheckStatus::Completed, CheckStatus::Completed),
            CheckStatus::Completed
        );
    }
}
