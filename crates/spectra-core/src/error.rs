use std::time::Duration;

use spectra_protocol::problem::{Problem, ProblemCode};
use spectra_protocol::session::{ConsentError, DiscoveryError};
use spectra_protocol::session_source::SourceError;
use spectra_protocol::signing::SigningError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("network error: {0}")]
    Network(#[from] reqwest::Error),
    #[error("backend answered {status} {}: {}", problem.title, problem.detail.as_deref().unwrap_or(""))]
    Problem {
        status: u16,
        problem: Box<Problem>,
        retry_after: Option<u64>,
    },
    #[error("backend answered HTTP {status}")]
    Status {
        status: u16,
        retry_after: Option<u64>,
    },
    #[error("malformed response: {0}")]
    Decode(String),
    #[error(transparent)]
    Source(#[from] SourceError),
    #[error(transparent)]
    Discovery(#[from] DiscoveryError),
    #[error(transparent)]
    Consent(#[from] ConsentError),
    #[error(transparent)]
    Signing(#[from] SigningError),
    #[error("TLS setup failed: {0}")]
    Tls(String),
    #[error("OS random number generator failed: {0}")]
    Random(getrandom::Error),
}

impl CoreError {
    /// Network errors, 429 and 5xx are retried while the session lives (DESIGN §12.5).
    pub fn is_retryable(&self) -> bool {
        match self {
            // A rejected certificate is permanent (and possibly an attack): fail fast.
            Self::Network(e) => !e.is_builder() && !is_tls_rejection(e),
            Self::Problem {
                status, problem, ..
            } => problem.code.is_retryable() || *status >= 500,
            Self::Status { status, .. } => *status >= 500 || *status == 429,
            _ => false,
        }
    }

    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            Self::Problem { retry_after, .. } | Self::Status { retry_after, .. } => {
                retry_after.map(Duration::from_secs)
            }
            _ => None,
        }
    }

    /// The machine-readable problem code, if the backend sent one.
    pub fn problem_code(&self) -> Option<ProblemCode> {
        match self {
            Self::Problem { problem, .. } => Some(problem.code),
            _ => None,
        }
    }
}

/// True if the error chain contains a rustls error (bad/untrusted certificate,
/// handshake failure). hyper wraps it in nested `io::Error`s, whose `source()`
/// skips the wrapped error, so those are unpacked with `get_ref()`.
fn is_tls_rejection(error: &reqwest::Error) -> bool {
    let mut pending: Vec<&(dyn std::error::Error + 'static)> = vec![error];
    let mut visited = 0;
    while let Some(current) = pending.pop() {
        visited += 1;
        if visited > 32 {
            break;
        }
        if current.is::<rustls::Error>() {
            return true;
        }
        if let Some(inner) = current
            .downcast_ref::<std::io::Error>()
            .and_then(|io| io.get_ref())
        {
            pending.push(inner);
        }
        if let Some(source) = current.source() {
            pending.push(source);
        }
    }
    false
}
