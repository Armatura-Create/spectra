//! SPECTRA mock backend: executable reference behaviour of `spec/PROTOCOL.md`
//! for client tests (phase P2). **Not for production**: one global lock, state in
//! memory, a throw-away TLS CA, and an unauthenticated `/mock/*` control API.
//!
//! Media (WHIP/WHEP) is not emulated: point `media_origin` at a local MediaMTX.

mod admin;
mod api;
mod auth;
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
    /// `https://host[:port]` of a WHIP/WHEP server, needed for `live_media` sessions.
    pub media_origin: Option<String>,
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
        .merge(admin::router(state.clone()));

    let handle = Handle::new();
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
