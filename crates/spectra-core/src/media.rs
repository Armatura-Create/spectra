//! Live media signalling (DESIGN §7.4): the WebView builds the peer connections,
//! Rust carries their SDP to the media server's WHIP/WHEP endpoints with the
//! media token, which the WebView never sees (AGENTS.md §4.8). Also the admin's
//! avatar, fetched here and handed to the UI as a checked `data:` URL.

use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use spectra_protocol::session::MediaConfig;
use url::Url;

use crate::error::CoreError;

/// Largest SDP accepted in either direction; real offers and answers are a few KiB.
pub const MAX_SDP_BYTES: usize = 64 * 1024;
/// Largest avatar accepted from the backend.
pub const MAX_AVATAR_BYTES: usize = 256 * 1024;

/// Which of the two media connections an SDP exchange is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaKind {
    /// WHIP: the player's screen and microphone.
    Publish,
    /// WHEP: the admin's voice.
    Listen,
}

/// The media endpoints of a claimed session and the resources created on them.
pub(crate) struct MediaLink {
    pub config: MediaConfig,
    whip: Url,
    whep: Url,
    /// WHIP/WHEP session resources from `Location`, deleted on renegotiation and at the end.
    resources: Mutex<[Option<Url>; 2]>,
}

impl MediaLink {
    /// `None` if an endpoint is not an https URL (the claim check already pinned
    /// both to the media origin the player agreed to).
    pub fn new(config: MediaConfig) -> Option<Self> {
        let whip = Url::parse(&config.whip_url).ok()?;
        let whep = Url::parse(&config.whep_url).ok()?;
        if whip.scheme() != "https" || whep.scheme() != "https" {
            return None;
        }
        Some(Self {
            config,
            whip,
            whep,
            resources: Mutex::new([None, None]),
        })
    }

    pub fn endpoint(&self, kind: MediaKind) -> &Url {
        match kind {
            MediaKind::Publish => &self.whip,
            MediaKind::Listen => &self.whep,
        }
    }

    fn slot(kind: MediaKind) -> usize {
        match kind {
            MediaKind::Publish => 0,
            MediaKind::Listen => 1,
        }
    }

    pub fn take_resource(&self, kind: MediaKind) -> Option<Url> {
        self.resources
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())[Self::slot(kind)]
        .take()
    }

    pub fn set_resource(&self, kind: MediaKind, resource: Option<Url>) {
        self.resources
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())[Self::slot(kind)] = resource;
    }
}

/// An SDP offer from the WebView: bounded and shaped like SDP.
pub fn check_offer(sdp: &str) -> Result<(), CoreError> {
    if sdp.len() > MAX_SDP_BYTES || !sdp.starts_with("v=0") {
        return Err(CoreError::Decode("not an SDP offer".into()));
    }
    Ok(())
}

/// An SDP answer from the media server, before it goes to the WebView.
pub fn check_answer(sdp: &str) -> Result<(), CoreError> {
    if !sdp.trim_start().starts_with("v=0") {
        return Err(CoreError::Decode(
            "the media server sent no SDP answer".into(),
        ));
    }
    Ok(())
}

/// The session resource from a WHIP/WHEP `Location` header (RFC 9725 §4.2),
/// resolved against the endpoint. Only kept on the endpoint's own origin: the
/// client never sends the media token anywhere else.
pub fn resource_url(endpoint: &Url, location: &str) -> Option<Url> {
    let url = endpoint.join(location).ok()?;
    same_origin(endpoint, &url).then_some(url)
}

pub fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default()
}

/// Image type by its first bytes; SVG is not accepted (it can carry scripts).
pub fn image_type(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if bytes.len() >= 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

/// `data:` URL for the UI (CSP allows `img-src data:`), or `None` for anything
/// that is not a small raster image.
pub fn avatar_data_url(bytes: &[u8]) -> Option<String> {
    use base64::Engine as _;
    if bytes.len() > MAX_AVATAR_BYTES {
        return None;
    }
    let mime = image_type(bytes)?;
    Some(format!(
        "data:{mime};base64,{}",
        base64::engine::general_purpose::STANDARD.encode(bytes)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offers_must_look_like_sdp() {
        assert!(check_offer("v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\n").is_ok());
        assert!(check_offer("").is_err());
        assert!(check_offer("<html>").is_err());
        assert!(check_offer(&format!("v=0{}", "a".repeat(MAX_SDP_BYTES))).is_err());
        assert!(check_answer("\r\nv=0\r\n").is_ok());
        assert!(check_answer("{\"error\":1}").is_err());
    }

    #[test]
    fn resources_stay_on_the_media_origin() {
        let endpoint = Url::parse("https://media.example:8443/media/whip/s1").unwrap();
        assert_eq!(
            resource_url(&endpoint, "/media/resource/s1/abc")
                .unwrap()
                .as_str(),
            "https://media.example:8443/media/resource/s1/abc"
        );
        assert_eq!(
            resource_url(&endpoint, "abc").unwrap().as_str(),
            "https://media.example:8443/media/whip/abc"
        );
        assert!(resource_url(&endpoint, "https://evil.example/x").is_none());
        assert!(resource_url(&endpoint, "http://media.example:8443/x").is_none());
        assert!(resource_url(&endpoint, "https://media.example/x").is_none());
    }

    #[test]
    fn only_raster_images_become_avatars() {
        let png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR";
        assert!(
            avatar_data_url(png)
                .unwrap()
                .starts_with("data:image/png;base64,")
        );
        assert_eq!(image_type(b"RIFF\0\0\0\0WEBPVP8 "), Some("image/webp"));
        assert_eq!(image_type(&[0xFF, 0xD8, 0xFF, 0xE0]), Some("image/jpeg"));
        assert!(avatar_data_url(b"<svg onload=alert(1)>").is_none());
        let mut big = png.to_vec();
        big.resize(MAX_AVATAR_BYTES + 1, 0);
        assert!(avatar_data_url(&big).is_none());
    }
}
