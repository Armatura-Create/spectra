//! HTTPS client for the backend contract: protocol header, server-clock offset,
//! request signatures and problem decoding (DESIGN §12, PROTOCOL §4–§6).

use std::sync::Mutex;
use std::time::{Duration, Instant};

use reqwest::{Method, Response, header};
use serde::de::DeserializeOwned;
use spectra_protocol::problem::{CONTENT_TYPE as PROBLEM_CONTENT_TYPE, Problem};
use spectra_protocol::signing::{HEADER_NONCE, HEADER_SIGNATURE, HEADER_TIMESTAMP, SessionKey};
use spectra_protocol::{HEADER_PROTOCOL, PROTOCOL_VERSION};
use url::Url;

use crate::error::CoreError;
use crate::local_unix_now;
use crate::retry::RetryPolicy;

#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// Sent as `User-Agent: SPECTRA/<version>`.
    pub client_version: String,
    /// Per-request timeout (not applied to the SSE stream).
    pub request_timeout: Duration,
    pub retry: RetryPolicy,
    /// Silence after which the control channel reconnects (pings come every ≤ 30 s).
    pub events_idle_timeout: Duration,
    pub heartbeat_interval: Duration,
    /// PEM of a development CA to trust *instead of* the OS roots (mock server).
    #[cfg(feature = "dev-ca")]
    pub dev_ca_pem: Option<String>,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            client_version: env!("CARGO_PKG_VERSION").into(),
            request_timeout: Duration::from_secs(30),
            retry: RetryPolicy::default(),
            events_idle_timeout: Duration::from_secs(75),
            heartbeat_interval: Duration::from_secs(15),
            #[cfg(feature = "dev-ca")]
            dev_ca_pem: None,
        }
    }
}

/// Largest response body accepted from the (untrusted) backend (AGENTS.md §4.9).
pub const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

pub struct ApiClient {
    http: reqwest::Client,
    clock: Mutex<Option<ClockAnchor>>,
    pub(crate) config: ClientConfig,
}

/// Server time anchored to a monotonic instant: a wall-clock change on the
/// player's PC mid-session cannot break signatures (DESIGN §12.4).
#[derive(Clone, Copy)]
struct ClockAnchor {
    server_time: i64,
    at: Instant,
    /// `server_time − local wall clock` when observed; reported, not used for signing.
    offset_secs: i64,
}

impl ApiClient {
    pub fn new(config: ClientConfig) -> Result<Self, CoreError> {
        // One provider in the whole tree (D34); ignore "already installed".
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        #[allow(unused_mut)]
        let mut builder = reqwest::Client::builder()
            .user_agent(format!("SPECTRA/{}", config.client_version))
            .connect_timeout(Duration::from_secs(15))
            .https_only(true)
            // Never leave the origin the player consented to: no 3xx following.
            .redirect(reqwest::redirect::Policy::none());
        #[cfg(feature = "dev-ca")]
        if let Some(pem) = &config.dev_ca_pem {
            let ca = reqwest::Certificate::from_pem(pem.as_bytes())
                .map_err(|e| CoreError::Tls(e.to_string()))?;
            builder = builder.tls_certs_only([ca]);
        }
        let http = builder.build().map_err(|e| CoreError::Tls(e.to_string()))?;
        Ok(Self {
            http,
            clock: Mutex::new(None),
            config,
        })
    }

    fn anchor(&self) -> Option<ClockAnchor> {
        *self
            .clock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Backend clock estimate, used for signatures: the last `server_time` plus the
    /// monotonic time elapsed since; the local wall clock before the first one.
    pub fn server_now(&self) -> i64 {
        match self.anchor() {
            Some(a) => a
                .server_time
                .saturating_add(i64::try_from(a.at.elapsed().as_secs()).unwrap_or(0)),
            None => local_unix_now(),
        }
    }

    pub fn observe_server_time(&self, server_time: i64) {
        let anchor = ClockAnchor {
            server_time,
            at: Instant::now(),
            offset_secs: server_time - local_unix_now(),
        };
        *self
            .clock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(anchor);
    }

    /// `server_time − local wall clock`, for the report (`timing.clock_skew_ms`).
    pub fn clock_offset_secs(&self) -> i64 {
        self.anchor().map_or(0, |a| a.offset_secs)
    }

    /// Unsigned GET (discovery, session info).
    pub(crate) async fn get_json<T: DeserializeOwned>(&self, url: Url) -> Result<T, CoreError> {
        let response = self
            .http
            .get(url)
            .header(HEADER_PROTOCOL, PROTOCOL_VERSION)
            .timeout(self.config.request_timeout)
            .send()
            .await?;
        decode(check(response).await?).await
    }

    /// Signed request (PROTOCOL §6). Re-signs on every call, so retries get a fresh nonce.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn signed(
        &self,
        method: Method,
        url: &Url,
        body: &[u8],
        key: &SessionKey,
        token: Option<&str>,
        headers: &[(&str, &str)],
        streaming: bool,
    ) -> Result<Response, CoreError> {
        let path = match url.query() {
            Some(query) => format!("{}?{query}", url.path()),
            None => url.path().to_owned(),
        };
        let signature = key.sign_request(method.as_str(), &path, self.server_now(), body)?;
        let mut request = self
            .http
            .request(method, url.clone())
            .header(HEADER_PROTOCOL, PROTOCOL_VERSION)
            .header(HEADER_TIMESTAMP, signature.timestamp.to_string())
            .header(HEADER_NONCE, signature.nonce)
            .header(HEADER_SIGNATURE, signature.signature)
            .body(body.to_vec());
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        if !streaming {
            request = request.timeout(self.config.request_timeout);
        }
        check(request.send().await?).await
    }

    /// WHIP/WHEP (RFC 9725 §4.2): POST an SDP offer with the media token. Returns
    /// the answer and the `Location` of the session resource. Not retried: the
    /// WebView starts a fresh exchange.
    pub(crate) async fn post_sdp(
        &self,
        url: &Url,
        token: &str,
        offer: &str,
    ) -> Result<(String, Option<String>), CoreError> {
        let response = self
            .http
            .post(url.clone())
            .bearer_auth(token)
            .header(header::CONTENT_TYPE, "application/sdp")
            .timeout(self.config.request_timeout)
            .body(offer.to_owned())
            .send()
            .await?;
        let response = check(response).await?;
        let location = response
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let body = read_limited(response, crate::media::MAX_SDP_BYTES).await?;
        let answer = String::from_utf8(body)
            .map_err(|_| CoreError::Decode("SDP answer is not UTF-8".into()))?;
        Ok((answer, location))
    }

    /// Ends a WHIP/WHEP session resource.
    pub(crate) async fn delete_resource(
        &self,
        url: &Url,
        token: &str,
        timeout: Duration,
    ) -> Result<(), CoreError> {
        let response = self
            .http
            .delete(url.clone())
            .bearer_auth(token)
            .timeout(timeout)
            .send()
            .await?;
        check(response).await.map(|_| ())
    }

    /// Unsigned GET of a small file (the admin's avatar), at most `max` bytes.
    pub(crate) async fn get_bytes(&self, url: Url, max: usize) -> Result<Vec<u8>, CoreError> {
        let response = self
            .http
            .get(url)
            .timeout(self.config.request_timeout)
            .send()
            .await?;
        read_limited(check(response).await?, max).await
    }
}

/// Turns non-2xx responses into errors, decoding RFC 9457 bodies when present.
async fn check(response: Response) -> Result<Response, CoreError> {
    if response.status().is_success() {
        return Ok(response);
    }
    let status = response.status().as_u16();
    let retry_after = response
        .headers()
        .get(header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse().ok());
    let is_problem = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with(PROBLEM_CONTENT_TYPE));
    if is_problem && let Ok(problem) = decode::<Problem>(response).await {
        return Err(CoreError::Problem {
            status,
            problem: Box::new(problem),
            retry_after,
        });
    }
    Err(CoreError::Status {
        status,
        retry_after,
    })
}

/// Reads a JSON body of at most [`MAX_RESPONSE_BYTES`].
pub(crate) async fn decode<T: DeserializeOwned>(response: Response) -> Result<T, CoreError> {
    let body = read_limited(response, MAX_RESPONSE_BYTES).await?;
    serde_json::from_slice(&body).map_err(|e| CoreError::Decode(e.to_string()))
}

/// Reads a body of at most `max` bytes, whatever `Content-Length` claims.
async fn read_limited(mut response: Response, max: usize) -> Result<Vec<u8>, CoreError> {
    let too_large = || CoreError::Decode(format!("response larger than {max} bytes"));
    if response.content_length().is_some_and(|n| n > max as u64) {
        return Err(too_large());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if body.len() + chunk.len() > max {
            return Err(too_large());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}
