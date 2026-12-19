//! `cargo run -p mock-server -- --help`

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use clap::Parser;
use mock_server::{BoxError, Config, SessionSpec};
use spectra_protocol::common::Capabilities;

/// SPECTRA mock backend — reference behaviour of the contract for client tests. NOT for production.
#[derive(Parser)]
#[command(version)]
struct Args {
    /// Address to listen on. Keep it on localhost: /mock/* has no authentication.
    #[arg(long, default_value = "127.0.0.1:8443")]
    bind: SocketAddr,
    /// Host name used in the session origin and the TLS certificate.
    #[arg(long, default_value = "localhost")]
    host: String,
    /// Directory for the CA certificate and accepted reports.
    #[arg(long, default_value = "mock-server-data")]
    out_dir: PathBuf,
    /// Protocol version(s) to advertise; e.g. `--protocol 2.0` to test 426.
    #[arg(long = "protocol", default_value = spectra_protocol::PROTOCOL_VERSION)]
    protocol_versions: Vec<String>,
    /// Probability of answering 503 to any contract request (0.0–1.0).
    #[arg(long, default_value_t = 0.0)]
    flaky_5xx: f64,
    /// Report size limit in bytes (compressed).
    #[arg(long, default_value_t = 20 * 1024 * 1024)]
    report_limit: usize,
    /// Session lookups per IP per minute.
    #[arg(long, default_value_t = 30)]
    lookups_per_minute: usize,
    /// Seconds the startup session's one-time code can be claimed.
    #[arg(long, default_value_t = 600)]
    code_ttl: u32,
    /// Session length after claim, seconds (`max_duration_s`).
    #[arg(long, default_value_t = 3600)]
    max_duration: u32,
    /// Media origin to advertise instead of this server's own `/media/*` (consent tests only).
    #[arg(long)]
    media_origin: Option<String>,
    /// Relay `/media/*` to this WHIP/WHEP server, e.g. a local MediaMTX at http://127.0.0.1:8889.
    #[arg(long)]
    media_upstream: Option<String>,
    /// Plain-HTTP address of the test admin page and /mock/* (localhost only).
    #[arg(long, default_value = "127.0.0.1:8444")]
    admin_http: SocketAddr,
    /// Run the server clock this many seconds ahead (negative: behind).
    #[arg(long, default_value_t = 0, allow_hyphen_values = true)]
    clock_offset: i64,
    /// Answer every contract request with 307 to this URL.
    #[arg(long)]
    redirect_to: Option<String>,
    /// Add an unannounced probe to claim responses (dishonest backend).
    #[arg(long)]
    tamper_claim: bool,
    #[arg(long)]
    live_media: bool,
    #[arg(long)]
    recording: bool,
    #[arg(long)]
    challenge: bool,
    #[arg(long)]
    rules: bool,
    /// Serve this ruleset JSON instead of the published example (implies --rules).
    #[arg(long)]
    ruleset: Option<PathBuf>,
    #[arg(long)]
    chat: bool,
}

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    let args = Args::parse();
    let ruleset = match &args.ruleset {
        Some(path) => Some(serde_json::from_str(&std::fs::read_to_string(path)?)?),
        None => None,
    };
    let config = Config {
        bind: args.bind,
        public_host: args.host,
        out_dir: Some(args.out_dir.clone()),
        protocol_versions: args.protocol_versions,
        flaky_5xx: args.flaky_5xx.clamp(0.0, 1.0),
        report_limit_bytes: args.report_limit,
        lookups_per_minute: args.lookups_per_minute,
        ping_interval: Duration::from_secs(15),
        media_origin: args.media_origin,
        media_upstream: args.media_upstream,
        admin_http: Some(args.admin_http),
        clock_offset_secs: args.clock_offset,
        redirect_to: args.redirect_to,
        tamper_claim: args.tamper_claim,
    };
    let running = mock_server::start(config).await?;
    let session = running.create_session(SessionSpec {
        capabilities: Capabilities {
            live_media: args.live_media,
            recording: args.recording,
            identity_challenge: args.challenge,
            backend_rules: args.rules || ruleset.is_some(),
            chat: args.chat,
        },
        inventory_window_days: None,
        code_ttl_s: Some(args.code_ttl),
        max_duration_s: Some(args.max_duration),
        ruleset,
    })?;

    println!(
        "SPECTRA mock backend (NOT for production) on {}",
        running.origin
    );
    println!(
        "CA certificate: {}",
        args.out_dir.join("mock-ca.pem").display()
    );
    println!("Session code:   {}", session.code);
    println!("File name:      {}", session.file_name);
    println!("Link:           {}", session.link);
    println!(
        "Admin API:      POST {0}/mock/sessions, GET|POST {0}/mock/sessions/<code>[/events]",
        running.origin
    );
    if args.live_media {
        println!(
            "Admin page:     http://{}/mock/admin?code={}",
            args.admin_http, session.code
        );
    }
    tokio::signal::ctrl_c().await?;
    running.shutdown();
    Ok(())
}
