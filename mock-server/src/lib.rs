//! SPECTRA mock backend: executable reference behaviour of `spec/PROTOCOL.md`
//! for client tests (phase P2). **Not for production**: one global lock, state in
//! memory, a throw-away TLS CA, and an unauthenticated `/mock/*` control API.
//!
//! Media (WHIP/WHEP): `/media/*` on the mock's own origin answers with a stub SDP,
//! or relays to `media_upstream` (a local MediaMTX) for live runs; `/mock/admin`
//! is a test admin page (`docs/WINDOWS_TESTING.md`, P8).

mod admin;
mod api;
mod auth;
mod media;
mod state;
pub mod tls;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum_server::Handle;

use state::AppState;
pub use state::SessionSpec;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Server configuration; every knob exists to reproduce a contract scenario.
#[derive(Debug, Clone)]
pub struct Config {
    /// Port 0 picks a free port (tests).
    pub bind: SocketAddr,
    /// Host name in the session origin and the TLS certificate.
    pub public_host: String,
    /// Accepted reports and the CA certificate are written here.
    pub out_dir: Option<PathBuf>,
    /// Advertised in discovery; the API answers 426 to other MAJOR versions.
    pub protocol_versions: Vec<String>,
    /// Probability (0.0–1.0) of answering 503 to any contract request.
    pub flaky_5xx: f64,
    /// Largest accepted (compressed) report body.
    pub report_limit_bytes: usize,
    /// `GET /v1/sessions/{code}` lookups allowed per IP per minute.
    pub lookups_per_minute: usize,
    /// Interval of SSE `ping` events.
    pub ping_interval: Duration,
    /// `https://host[:port]` advertised as the media origin; default: this server
    /// (`/media/*`). Another origin is only for consent tests: nothing serves it.
    pub media_origin: Option<String>,
    /// `http://127.0.0.1:8889`: a local MediaMTX that `/media/*` relays to.
    /// Without it the media endpoints answer with a stub SDP.
    pub media_upstream: Option<String>,
    /// Plain-HTTP listener on localhost for the admin page and `/mock/*` (no TLS
    /// warning in the browser; `http://127.0.0.1` is a secure context for the microphone).
    pub admin_http: Option<SocketAddr>,
    /// The server's clock runs this many seconds ahead of the machine (clock-skew tests).
    pub clock_offset_secs: i64,
    /// Answer every contract request with `307` to this URL (redirect tests).
    pub redirect_to: Option<String>,
    /// Add a probe to the ruleset in claim responses: a dishonest backend (consent tests).
    pub tamper_claim: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            bind: SocketAddr::from(([127, 0, 0, 1], 8443)),
            public_host: "localhost".into(),
            out_dir: None,
            protocol_versions: vec![spectra_protocol::PROTOCOL_VERSION.into()],
            flaky_5xx: 0.0,
            report_limit_bytes: 20 * 1024 * 1024,
            lookups_per_minute: 30,
            ping_interval: Duration::from_secs(15),
            media_origin: None,
            media_upstream: None,
            admin_http: None,
            clock_offset_secs: 0,
            redirect_to: None,
            tamper_claim: false,
        }
    }
}

/// A started server.
pub struct Running {
    pub addr: SocketAddr,
    /// `https://<public_host>:<port>`.
    pub origin: String,
    /// PEM of the throw-away CA that signed the server certificate.
    pub ca_pem: String,
    state: Arc<AppState>,
    handle: Handle<SocketAddr>,
}

impl Running {
    /// Creates a session as the admin would (same as `POST /mock/sessions`).
    pub fn create_session(&self, spec: SessionSpec) -> Result<state::CreatedSession, String> {
        self.state.create_session(spec)
    }

    /// Sends a control event to a session (same as `POST /mock/sessions/{code}/events`).
    pub fn push_event(
        &self,
        code: &str,
        event: spectra_protocol::events::ControlEvent,
    ) -> Option<u64> {
        self.state
            .lock()
            .sessions
            .get_mut(code)
            .map(|s| s.push_event(event))
    }

    /// Last progress update received for a session.
    pub fn last_state(&self, code: &str) -> Option<spectra_protocol::session::StateUpdate> {
        self.state
            .lock()
            .sessions
            .get(code)
            .and_then(|s| s.last_state.clone())
    }

    /// Id of the stored report, if any.
    pub fn report_id(&self, code: &str) -> Option<String> {
        self.state
            .lock()
            .sessions
            .get(code)
            .and_then(|s| s.report.as_ref().map(|r| r.report_id.clone()))
    }

    /// The stored report exactly as received (signature verified), if any.
    pub fn report(&self, code: &str) -> Option<serde_json::Value> {
        self.state
            .lock()
            .sessions
            .get(code)
            .and_then(|s| s.report.as_ref().map(|r| r.report.clone()))
    }

    /// WHIP/WHEP requests the session's media endpoints received.
    pub fn media_log(&self, code: &str) -> Vec<String> {
        self.state
            .lock()
            .sessions
            .get(code)
            .map(|s| s.media_log.clone())
            .unwrap_or_default()
    }

    /// How the session was ended, if it was.
    pub fn ended(&self, code: &str) -> Option<String> {
        self.state
            .lock()
            .sessions
            .get(code)
            .and_then(|s| s.ended.clone())
    }

    pub fn shutdown(&self) {
        self.handle.shutdown();
    }
}

pub async fn start(config: Config) -> Result<Running, BoxError> {
    // Same provider as the client: aws-lc-rs (post-quantum hybrid key exchange).
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let tls = tls::generate(&config.public_host)?;
    if let Some(dir) = &config.out_dir {
        std::fs::create_dir_all(dir)?;
        std::fs::write(dir.join("mock-ca.pem"), &tls.ca_pem)?;
    }
    let rustls_config = axum_server::tls_rustls::RustlsConfig::from_pem(
        tls.cert_pem.into_bytes(),
        tls.key_pem.into_bytes(),
    )
    .await?;

    let listener = std::net::TcpListener::bind(config.bind)?;
    let addr = listener.local_addr()?;
    let origin = format!("https://{}:{}", config.public_host, addr.port());
    let state = Arc::new(AppState::new(config, origin.clone()));

    let app = Router::new()
        .merge(api::router(state.clone()))
        .merge(media::router(state.clone()))
        .merge(admin::router(state.clone()))
        .merge(media::admin_router(state.clone()));

    let handle = Handle::new();
    if let Some(bind) = state.config.admin_http {
        let admin = Router::new()
            .merge(admin::router(state.clone()))
            .merge(media::admin_router(state.clone()));
        let server = axum_server::from_tcp(std::net::TcpListener::bind(bind)?)?
            .handle(handle.clone())
            .serve(admin.into_make_service());
        tokio::spawn(server);
    }
    let server = axum_server::from_tcp_rustls(listener, rustls_config)?
        .handle(handle.clone())
        .serve(app.into_make_service_with_connect_info::<SocketAddr>());
    tokio::spawn(server);

    Ok(Running {
        addr,
        origin,
        ca_pem: tls.ca_pem,
        state,
        handle,
    })
}
