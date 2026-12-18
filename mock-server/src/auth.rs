//! Problem responses and request-signature verification (PROTOCOL §6, §11).

use std::collections::HashMap;

use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use spectra_protocol::problem::{CONTENT_TYPE, Problem, ProblemCode};
use spectra_protocol::signing::{
    HEADER_NONCE, HEADER_SIGNATURE, HEADER_TIMESTAMP, MAX_CLOCK_SKEW_SECS, PublicKey,
    RequestSignature, verify_request,
};

use crate::state::now_unix;

/// Nonces are remembered for at least twice the accepted clock skew.
const NONCE_RETENTION_SECS: i64 = 2 * MAX_CLOCK_SKEW_SECS;

#[derive(Debug)]
pub struct ApiError {
    /// Boxed: keeps `Result<_, ApiError>` small on the happy path.
    pub problem: Box<Problem>,
    pub retry_after: Option<u64>,
}

impl ApiError {
    pub fn new(code: ProblemCode, title: impl Into<String>) -> Self {
        Self {
            problem: Box::new(Problem {
                type_uri: None,
                title: title.into(),
                status: status_of(code).as_u16(),
                detail: None,
                code,
                min_client_version: None,
                releases_url: None,
            }),
            retry_after: None,
        }
    }

    pub fn detail(mut self, detail: impl Into<String>) -> Self {
        self.problem.detail = Some(detail.into());
        self
    }
}

pub fn status_of(code: ProblemCode) -> StatusCode {
    use ProblemCode::*;
    match code {
        InvalidRequest | ConsentMismatch => StatusCode::BAD_REQUEST,
        SignatureInvalid | ReplayDetected => StatusCode::UNAUTHORIZED,
        SessionNotFound => StatusCode::NOT_FOUND,
        SessionConsumed | ReportConflict | CapabilityUnavailable => StatusCode::CONFLICT,
        SessionExpired => StatusCode::GONE,
        ReportTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        ProtocolUnsupported => StatusCode::UPGRADE_REQUIRED,
        RateLimited => StatusCode::TOO_MANY_REQUESTS,
        Unknown => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.problem.status).unwrap_or(StatusCode::BAD_REQUEST);
        let body = serde_json::to_string(&self.problem).unwrap_or_default();
        let mut response = (status, [(header::CONTENT_TYPE, CONTENT_TYPE)], body).into_response();
        if let Some(secs) = self.retry_after {
            if let Ok(value) = secs.to_string().parse() {
                response.headers_mut().insert(header::RETRY_AFTER, value);
            }
        }
        response
    }
}

pub type ApiResult<T> = Result<T, ApiError>;

pub fn invalid(detail: impl Into<String>) -> ApiError {
    ApiError::new(ProblemCode::InvalidRequest, "Invalid request").detail(detail)
}

fn bad_signature(detail: &str) -> ApiError {
    ApiError::new(ProblemCode::SignatureInvalid, "Invalid request signature").detail(detail)
}

/// Verifies `Spectra-*` headers against `key`, the ±60 s window and the nonce store.
/// `body` is the request body exactly as received (compressed for the report).
pub fn verify_signed(
    headers: &HeaderMap,
    method: &str,
    path_and_query: &str,
    body: &[u8],
    key: &PublicKey,
    nonces: &mut HashMap<String, i64>,
) -> ApiResult<()> {
    let text = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    let (Some(timestamp), Some(nonce), Some(signature)) = (
        text(HEADER_TIMESTAMP),
        text(HEADER_NONCE),
        text(HEADER_SIGNATURE),
    ) else {
        return Err(bad_signature(
            "missing Spectra-Timestamp, Spectra-Nonce or Spectra-Signature",
        ));
    };
    let timestamp: i64 = timestamp
        .parse()
        .map_err(|_| bad_signature("malformed timestamp"))?;
    let signature = RequestSignature {
        timestamp,
        nonce,
        signature,
    };
    verify_request(key, method, path_and_query, &signature, body)
        .map_err(|e| bad_signature(&e.to_string()))?;

    let now = now_unix();
    if (now - timestamp).abs() > MAX_CLOCK_SKEW_SECS {
        return Err(bad_signature(
            "timestamp outside the ±60 s window; use server_time",
        ));
    }
    nonces.retain(|_, seen| now - *seen <= NONCE_RETENTION_SECS);
    if nonces.insert(signature.nonce, now).is_some() {
        return Err(ApiError::new(
            ProblemCode::ReplayDetected,
            "Nonce already used",
        ));
    }
    Ok(())
}

/// `Authorization: Bearer <token>` check (constant-time is unnecessary for a mock).
pub fn bearer_matches(headers: &HeaderMap, token: &str) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        == Some(token)
}
