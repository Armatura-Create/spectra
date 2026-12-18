//! Where a session comes from (D15, DESIGN §12.1).
//!
//! 1. The executable's own file name: `SPECTRA_<host>[~<port>]_<code>.exe`,
//!    tolerating the ` (1)`, `(1)`, `-1` suffixes browsers append to duplicates.
//! 2. An `https://` link with a `spectra_session=<code>` query parameter
//!    (clipboard fallback or manual entry).
//!
//! Both yield the backend origin and a one-time session code. Only HTTPS exists:
//! there is no way to express a plain-HTTP backend.

use thiserror::Error;
use url::Url;

/// Query parameter that carries the session code in a link.
pub const LINK_QUERY_PARAM: &str = "spectra_session";

/// Session codes are Crockford Base32; 10 chars = 50 bits (DESIGN §12.1).
pub const CODE_MIN_LEN: usize = 10;
pub const CODE_MAX_LEN: usize = 16;
const CROCKFORD_ALPHABET: &str = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

const FILE_PREFIX: &str = "SPECTRA_";
const FILE_EXTENSION: &str = ".exe";
const MAX_HOST_LEN: usize = 253;
const MAX_LABEL_LEN: usize = 63;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SourceError {
    #[error("file name does not follow SPECTRA_<host>_<code>.exe")]
    NotSessionFileName,
    #[error("invalid backend host")]
    InvalidHost,
    #[error("invalid backend port")]
    InvalidPort,
    #[error("invalid session code")]
    InvalidCode,
    #[error("invalid link")]
    InvalidLink,
    #[error("only https links are accepted")]
    NotHttps,
    #[error("link has no `{LINK_QUERY_PARAM}` parameter")]
    MissingCode,
}

/// Backend origin + one-time session code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSource {
    /// Lowercase ASCII host (IDNA A-label, i.e. punycode for non-ASCII domains).
    host: String,
    /// `None` means the default HTTPS port 443.
    port: Option<u16>,
    /// Upper-case Crockford Base32.
    code: String,
}

impl SessionSource {
    /// Parses the file name (not a full path) of the running executable.
    pub fn from_file_name(file_name: &str) -> Result<Self, SourceError> {
        let stem = strip_suffix_ignore_case(file_name.trim(), FILE_EXTENSION)
            .ok_or(SourceError::NotSessionFileName)?;
        let stem = strip_duplicate_suffix(stem);
        let rest =
            strip_prefix_ignore_case(stem, FILE_PREFIX).ok_or(SourceError::NotSessionFileName)?;
        let (host_port, code) = rest
            .rsplit_once('_')
            .ok_or(SourceError::NotSessionFileName)?;

        // ':' is not allowed in Windows file names, so the port uses '~'.
        let (host, port) = match host_port.split_once('~') {
            Some((host, port)) => (host, Some(parse_port(port)?)),
            None => (host_port, None),
        };

        Ok(Self {
            host: validate_host(host)?,
            port: port.filter(|&p| p != 443),
            code: normalize_code(code)?,
        })
    }

    /// Parses a link pasted by the player or found in the clipboard.
    pub fn from_link(link: &str) -> Result<Self, SourceError> {
        let url = Url::parse(link.trim()).map_err(|_| SourceError::InvalidLink)?;
        if url.scheme() != "https" {
            return Err(SourceError::NotHttps);
        }
        // `https://good.example@evil.example/` style links only confuse the player.
        if !url.username().is_empty() || url.password().is_some() {
            return Err(SourceError::InvalidLink);
        }
        let host = url.host_str().ok_or(SourceError::InvalidHost)?.to_owned();
        let code = url
            .query_pairs()
            .find(|(key, _)| key == LINK_QUERY_PARAM)
            .map(|(_, value)| value.into_owned())
            .ok_or(SourceError::MissingCode)?;

        Ok(Self {
            host,
            port: url.port(), // `Url` already drops the default 443.
            code: normalize_code(&code)?,
        })
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> Option<u16> {
        self.port
    }

    pub fn code(&self) -> &str {
        &self.code
    }

    /// `https://host[:port]` — the only origin the client may talk to for this session.
    pub fn origin(&self) -> String {
        match self.port {
            Some(port) => format!("https://{}:{port}", self.host),
            None => format!("https://{}", self.host),
        }
    }
}

fn strip_suffix_ignore_case<'a>(s: &'a str, suffix: &str) -> Option<&'a str> {
    let split = s.len().checked_sub(suffix.len())?;
    let (head, tail) = (s.get(..split)?, s.get(split..)?);
    tail.eq_ignore_ascii_case(suffix).then_some(head)
}

fn strip_prefix_ignore_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let (head, tail) = (s.get(..prefix.len())?, s.get(prefix.len()..)?);
    head.eq_ignore_ascii_case(prefix).then_some(tail)
}

/// Removes ` (12)`, `(12)` or `-12` that browsers add when the file already exists.
/// Safe because session codes never contain `(`, `)` or `-`.
fn strip_duplicate_suffix(stem: &str) -> &str {
    let is_counter =
        |s: &str| !s.is_empty() && s.len() <= 3 && s.bytes().all(|b| b.is_ascii_digit());

    if let Some(inner) = stem.strip_suffix(')') {
        if let Some((head, counter)) = inner.rsplit_once('(') {
            if is_counter(counter) {
                return head.strip_suffix(' ').unwrap_or(head);
            }
        }
    }
    if let Some((head, counter)) = stem.rsplit_once('-') {
        if is_counter(counter) && !head.ends_with('_') {
            return head;
        }
    }
    stem
}

fn parse_port(port: &str) -> Result<u16, SourceError> {
    match port.parse::<u16>() {
        Ok(p) if p != 0 && port.bytes().all(|b| b.is_ascii_digit()) => Ok(p),
        _ => Err(SourceError::InvalidPort),
    }
}

/// Accepts only an ASCII hostname (A-labels), returned lowercased.
fn validate_host(host: &str) -> Result<String, SourceError> {
    let host = host.to_ascii_lowercase();
    let labels_ok = !host.is_empty()
        && host.len() <= MAX_HOST_LEN
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= MAX_LABEL_LEN
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        });
    if !labels_ok {
        return Err(SourceError::InvalidHost);
    }
    // Let the WHATWG URL parser reject malformed punycode (`xn--` labels) and
    // confirm it keeps the host byte-for-byte.
    let url = Url::parse(&format!("https://{host}/")).map_err(|_| SourceError::InvalidHost)?;
    if url.host_str() != Some(host.as_str()) {
        return Err(SourceError::InvalidHost);
    }
    Ok(host)
}

fn normalize_code(code: &str) -> Result<String, SourceError> {
    let code = code.to_ascii_uppercase();
    let valid = (CODE_MIN_LEN..=CODE_MAX_LEN).contains(&code.len())
        && code.chars().all(|c| CROCKFORD_ALPHABET.contains(c));
    if valid {
        Ok(code)
    } else {
        Err(SourceError::InvalidCode)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(name: &str) -> Result<SessionSource, SourceError> {
        SessionSource::from_file_name(name)
    }

    #[test]
    fn parses_plain_file_name() {
        let s = file("SPECTRA_cs.example.com_K7F2QX9A3M.exe").unwrap();
        assert_eq!(s.host(), "cs.example.com");
        assert_eq!(s.port(), None);
        assert_eq!(s.code(), "K7F2QX9A3M");
        assert_eq!(s.origin(), "https://cs.example.com");
    }

    #[test]
    fn is_case_insensitive_and_normalizes() {
        let s = file("spectra_CS.Example.COM_k7f2qx9a3m.EXE").unwrap();
        assert_eq!(s.host(), "cs.example.com");
        assert_eq!(s.code(), "K7F2QX9A3M");
    }

    #[test]
    fn tolerates_browser_duplicate_suffixes() {
        for name in [
            "SPECTRA_cs.example.com_K7F2QX9A3M (1).exe",
            "SPECTRA_cs.example.com_K7F2QX9A3M(12).exe",
            "SPECTRA_cs.example.com_K7F2QX9A3M-2.exe",
        ] {
            assert_eq!(file(name).unwrap().code(), "K7F2QX9A3M", "{name}");
        }
    }

    #[test]
    fn parses_port_and_drops_default() {
        let s = file("SPECTRA_localhost~8443_K7F2QX9A3M.exe").unwrap();
        assert_eq!(s.origin(), "https://localhost:8443");
        assert_eq!(
            file("SPECTRA_a.example~443_K7F2QX9A3M.exe").unwrap().port(),
            None
        );
    }

    #[test]
    fn accepts_punycode_host() {
        let s = file("SPECTRA_xn--e1afmkfd.xn--p1ai_K7F2QX9A3M.exe").unwrap();
        assert_eq!(s.host(), "xn--e1afmkfd.xn--p1ai");
    }

    #[test]
    fn rejects_bad_file_names() {
        let cases = [
            ("notepad.exe", SourceError::NotSessionFileName),
            (
                "SPECTRA_cs.example.com_K7F2QX9A3M.msi",
                SourceError::NotSessionFileName,
            ),
            ("SPECTRA_K7F2QX9A3M.exe", SourceError::NotSessionFileName),
            (
                "SPECTRA_cs.example.com_SHORT1.exe",
                SourceError::InvalidCode,
            ),
            (
                "SPECTRA_cs.example.com_K7F2QX9A3I.exe",
                SourceError::InvalidCode,
            ), // I not in alphabet
            (
                "SPECTRA_-bad.example_K7F2QX9A3M.exe",
                SourceError::InvalidHost,
            ),
            (
                "SPECTRA_bad..example_K7F2QX9A3M.exe",
                SourceError::InvalidHost,
            ),
            ("SPECTRA_сервер.рф_K7F2QX9A3M.exe", SourceError::InvalidHost), // must be A-label
            (
                "SPECTRA_localhost~0_K7F2QX9A3M.exe",
                SourceError::InvalidPort,
            ),
            (
                "SPECTRA_localhost~70000_K7F2QX9A3M.exe",
                SourceError::InvalidPort,
            ),
            (
                "SPECTRA_localhost~+80_K7F2QX9A3M.exe",
                SourceError::InvalidPort,
            ),
        ];
        for (name, expected) in cases {
            assert_eq!(file(name), Err(expected), "{name}");
        }
    }

    #[test]
    fn parses_link() {
        let s = SessionSource::from_link(
            " https://cs.example.com:8443/check?x=1&spectra_session=k7f2qx9a3m ",
        )
        .unwrap();
        assert_eq!(s.origin(), "https://cs.example.com:8443");
        assert_eq!(s.code(), "K7F2QX9A3M");
    }

    #[test]
    fn link_converts_unicode_host_to_punycode() {
        let s = SessionSource::from_link("https://пример.рф/?spectra_session=K7F2QX9A3M").unwrap();
        assert_eq!(s.host(), "xn--e1afmkfd.xn--p1ai");
    }

    #[test]
    fn rejects_bad_links() {
        let cases = [
            (
                "http://cs.example.com/?spectra_session=K7F2QX9A3M",
                SourceError::NotHttps,
            ),
            (
                "https://cs.example.com/?code=K7F2QX9A3M",
                SourceError::MissingCode,
            ),
            (
                "https://good.example@evil.example/?spectra_session=K7F2QX9A3M",
                SourceError::InvalidLink,
            ),
            ("not a url", SourceError::InvalidLink),
            (
                "https://cs.example.com/?spectra_session=bad",
                SourceError::InvalidCode,
            ),
        ];
        for (link, expected) in cases {
            assert_eq!(SessionSource::from_link(link), Err(expected), "{link}");
        }
    }
}
