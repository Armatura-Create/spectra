#![no_main]
//! What the media server and the backend hand back around WHIP/WHEP: the
//! `Location` of the session resource (the media token is only ever sent to the
//! endpoint's own origin), SDP answers, and the admin's avatar (only small raster
//! images reach the UI, never SVG).

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use spectra_core::media;
use url::Url;

static ENDPOINT: LazyLock<Url> = LazyLock::new(|| {
    Url::parse("https://media.cs.example.com/whip/s_01JF5X0J8Q").expect("valid URL")
});

fuzz_target!(|data: &[u8]| {
    if let Some(url) = media::avatar_data_url(data) {
        let raster = ["png", "jpeg", "gif", "webp"]
            .iter()
            .any(|kind| url.starts_with(&format!("data:image/{kind};base64,")));
        assert!(raster, "{}", &url[..url.len().min(40)]);
    }
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Some(resource) = media::resource_url(&ENDPOINT, text) {
        assert!(media::same_origin(&ENDPOINT, &resource));
        assert_eq!(resource.scheme(), "https");
        assert_eq!(resource.host_str(), ENDPOINT.host_str());
    }
    let _ = media::check_answer(text);
    let _ = media::check_offer(text);
});
