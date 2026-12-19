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
pub mod devices;
pub mod drivers;
pub mod eventlog;
pub mod files;
pub mod ntpath;
pub mod pca;
pub mod prefetch;
pub mod probes;
pub mod redact;
pub mod steam;
pub mod usn;
pub mod vdf;
#[cfg(windows)]
#[allow(unsafe_code)]
pub mod win;
mod xml;

use spectra_protocol::report::{CheckError, CheckStatus, Coverage};

/// A collector's result plus what a check reports about itself.
#[derive(Debug, Clone, PartialEq)]
pub struct Collected<T> {
    pub value: T,
    pub status: CheckStatus,
    pub truncated: bool,
    pub limitations: Vec<String>,
    pub errors: Vec<CheckError>,
    /// Time span the data really covers (history checks).
    pub coverage: Option<Coverage>,
}

impl<T> Collected<T> {
    pub fn completed(value: T) -> Self {
        Self {
            value,
            status: CheckStatus::Completed,
            truncated: false,
            limitations: Vec::new(),
            errors: Vec::new(),
            coverage: None,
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
        self.coverage = self.coverage.take().or(other.coverage);
        other.value
    }
}

/// Status of a check made of two parts: the same status if both agree,
/// otherwise `partial` (some of it was done, some was not).
pub fn combined_status(a: CheckStatus, b: CheckStatus) -> CheckStatus {
    if a == b { a } else { CheckStatus::Partial }
}

/// This machine's clock, Unix seconds.
pub fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Unix seconds → RFC 3339 UTC.
pub fn rfc3339(unix: i64) -> Option<String> {
    let t = time::OffsetDateTime::from_unix_timestamp(unix).ok()?;
    t.format(&time::format_description::well_known::Rfc3339)
        .ok()
}

/// Seconds between 1601-01-01 (FILETIME epoch) and 1970-01-01.
const FILETIME_UNIX_DIFF: i64 = 11_644_473_600;

/// FILETIME (100 ns ticks since 1601, UTC) → Unix seconds; `None` for 0 or out of range.
pub fn filetime_to_unix(ticks: u64) -> Option<i64> {
    if ticks == 0 {
        return None;
    }
    i64::try_from(ticks / 10_000_000)
        .ok()
        .map(|s| s - FILETIME_UNIX_DIFF)
}

/// Unix seconds → FILETIME ticks (for tests and window checks).
pub fn unix_to_filetime(unix: i64) -> u64 {
    u64::try_from(unix + FILETIME_UNIX_DIFF).unwrap_or(0) * 10_000_000
}

/// Proleptic Gregorian date and time (UTC) → Unix seconds; `None` if invalid.
/// Years outside the FILETIME and RFC 3339 range (1601–9999) are invalid: the
/// text comes from files a cheater can rewrite, and the arithmetic must not overflow.
pub fn civil_to_unix(year: i64, month: u32, day: u32, h: u32, m: u32, s: u32) -> Option<i64> {
    if !(1601..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || h > 23
        || m > 59
        || s > 60
    {
        return None;
    }
    // Howard Hinnant's days_from_civil.
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (i64::from(month) + 9) % 12;
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + i64::from(h) * 3600 + i64::from(m) * 60 + i64::from(s))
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

    #[test]
    fn time_conversions_agree() {
        assert_eq!(civil_to_unix(1970, 1, 1, 0, 0, 0), Some(0));
        assert_eq!(civil_to_unix(2026, 12, 19, 10, 43, 5), Some(1_797_676_985));
        assert_eq!(civil_to_unix(2024, 2, 29, 0, 0, 0), Some(1_709_164_800));
        assert_eq!(civil_to_unix(2026, 13, 1, 0, 0, 0), None);
        // Found by fuzzing (`pca`): a huge year overflowed the arithmetic.
        assert_eq!(civil_to_unix(99_999_999_999_999, 1, 1, 0, 0, 0), None);
        assert_eq!(civil_to_unix(i64::MIN, 1, 1, 0, 0, 0), None);
        let unix = 1_797_676_985;
        assert_eq!(filetime_to_unix(unix_to_filetime(unix)), Some(unix));
        assert_eq!(filetime_to_unix(0), None);
        assert_eq!(
            rfc3339(civil_to_unix(2026, 12, 19, 10, 43, 5).unwrap()).as_deref(),
            Some("2026-12-19T10:43:05Z")
        );
    }
}
