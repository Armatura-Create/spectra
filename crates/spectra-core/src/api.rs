//! HTTPS client for the backend contract: protocol header, server-clock offset,
//! request signatures and problem decoding (DESIGN §12, PROTOCOL §4–§6).

use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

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

pub struct ApiClient {
    http: reqwest::Client,
    /// `server_time − local clock`, seconds (DESIGN §12.4).
    offset_secs: AtomicI64,
    pub(crate) config: ClientConfig,
}

impl ApiClient {
    pub fn new(config: ClientConfig) -> Result<Self, CoreError> {
        // One provider in the whole tree (D34); ignore "already installed".
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        #[allow(unused_mut)]
        let mut builder = reqwest::Client::builder()
            .user_agent(format!("SPECTRA/{}", config.client_version))
            .connect_timeout(Duration::from_secs(15))
            .https_only(true);
        #[cfg(feature = "dev-ca")]
        if let Some(pem) = &config.dev_ca_pem {
            let ca = reqwest::Certificate::from_pem(pem.as_bytes())
                .map_err(|e| CoreError::Tls(e.to_string()))?;
            builder = builder.tls_certs_only([ca]);
        }
        let http = builder.build().map_err(|e| CoreError::Tls(e.to_string()))?;
        Ok(Self {
            http,
            offset_secs: AtomicI64::new(0),
            config,
        })
    }

    /// Backend clock estimate, used for signatures.
    pub fn server_now(&self) -> i64 {
        local_unix_now() + self.offset_secs.load(Ordering::Relaxed)
    }

    pub fn observe_server_time(&self, server_time: i64) {
        self.offset_secs
            .store(server_time - local_unix_now(), Ordering::Relaxed);
    }

    pub fn clock_offset_secs(&self) -> i64 {
        self.offset_secs.load(Ordering::Relaxed)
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
    if is_problem {
        if let Ok(problem) = decode::<Problem>(response).await {
            return Err(CoreError::Problem {
                status,
                problem: Box::new(problem),
                retry_after,
            });
        }
    }
    Err(CoreError::Status {
        status,
        retry_after,
    })
}

pub(crate) async fn decode<T: DeserializeOwned>(response: Response) -> Result<T, CoreError> {
    let bytes = response.bytes().await?;
    serde_json::from_slice(&bytes).map_err(|e| CoreError::Decode(e.to_string()))
}
