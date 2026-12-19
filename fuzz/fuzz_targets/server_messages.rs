#![no_main]
//! JSON the backend answers with: discovery, session info (shown before consent),
//! the claim response (compared with the consent, carries the ruleset) and
//! problem+json. The first byte picks the message. Invariants: whatever passes the
//! checks keeps the client on the origins the player agreed to.

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use spectra_protocol::problem::Problem;
use spectra_protocol::session::{ClaimResponse, Discovery, SessionInfo, verify_claim};
use spectra_protocol::session_source::SessionSource;
use url::Url;

static SOURCE: LazyLock<SessionSource> = LazyLock::new(|| {
    SessionSource::from_file_name("SPECTRA_cs.example.com_K7F2QX9A3M.exe").expect("valid name")
});
static INFO: LazyLock<SessionInfo> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../spec/examples/session-info.full.json"))
        .expect("example session info parses")
});
static API: LazyLock<Url> =
    LazyLock::new(|| Url::parse("https://cs.example.com/spectra-api/").expect("valid URL"));

fuzz_target!(|data: &[u8]| {
    let Some((&kind, json)) = data.split_first() else {
        return;
    };
    match kind % 4 {
        0 => {
            let Ok(discovery) = serde_json::from_slice::<Discovery>(json) else {
                return;
            };
            if let Ok(api) = discovery.validate_for(&SOURCE) {
                assert_eq!(api.scheme(), "https");
                assert_eq!(api.host_str(), Some(SOURCE.host()));
                assert_eq!(api.port(), SOURCE.port());
            }
        }
        1 => {
            let Ok(info) = serde_json::from_slice::<SessionInfo>(json) else {
                return;
            };
            // The consent shows the parsed host of `media_origin`, and the claim
            // check compares the parsed origin: both read it the same way (the
            // URL parser also accepts forms such as `https:/host`).
            if info.validate().is_ok()
                && let Some(origin) = &info.media_origin
            {
                let url = Url::parse(origin).expect("a validated origin parses");
                assert_eq!(url.scheme(), "https");
                assert!(url.host_str().is_some());
            }
        }
        2 => {
            let Ok(claim) = serde_json::from_slice::<ClaimResponse>(json) else {
                return;
            };
            if verify_claim(&INFO, &API, &claim).is_ok() {
                let control = Url::parse(&claim.control_url).expect("checked URL");
                assert_eq!(control.origin(), API.origin());
                if let (Some(media), Some(origin)) = (&claim.media, &INFO.media_origin) {
                    let origin = Url::parse(origin).expect("example origin").origin();
                    for endpoint in [&media.whip_url, &media.whep_url] {
                        let endpoint = Url::parse(endpoint).expect("checked URL");
                        assert_eq!(endpoint.origin(), origin);
                    }
                }
            }
        }
        _ => {
            if let Ok(problem) = serde_json::from_slice::<Problem>(json) {
                let _ = problem.code.is_retryable();
            }
        }
    }
});
