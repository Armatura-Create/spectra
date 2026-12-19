//! What the WebView reports about live media (DESIGN §7.4), and which monitor
//! the captured screen is. WebRTC gives no monitor id, so the match is made by
//! the capture's source label where it names the monitor handle [S], else by a
//! resolution no other monitor has.

use serde::Deserialize;
use spectra_protocol::session::MicrophoneState;

/// Longest capture label kept (Chromium's are like `screen:65537:0`).
const MAX_LABEL_CHARS: usize = 128;

/// A monitor of this PC, in the order the protocol numbers them (left to right).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Screen {
    pub handle: isize,
    pub width: u32,
    pub height: u32,
}

/// The captured screen as the WebView sees it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Capture {
    /// `MediaStreamTrack.label`.
    pub label: String,
    /// `getSettings()` of the track before any downscaling.
    pub width: u32,
    pub height: u32,
    /// Grows with every new capture: a new one answers the admin's request.
    pub seq: u32,
}

/// `media_status` from the WebView, on every change.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct MediaStatus {
    /// The WHIP connection is up.
    pub publishing: bool,
    /// The WHEP connection is up.
    pub listening: bool,
    pub microphone: MicrophoneState,
    /// `None` while nothing is shared.
    pub screen: Option<Capture>,
}

/// 0-based index of the captured monitor in `monitors`, if it can be told.
pub fn streamed_index(monitors: &[Screen], capture: &Capture) -> Option<u8> {
    let label: String = capture.label.chars().take(MAX_LABEL_CHARS).collect();
    // `screen:<id>:<n>`: Chromium's desktop source id, which for Windows Graphics
    // Capture is the HMONITOR value [S: checked on the live run].
    let by_handle = label
        .strip_prefix("screen:")
        .and_then(|rest| rest.split(':').next())
        .and_then(|id| id.parse::<i64>().ok())
        .and_then(|id| {
            monitors
                .iter()
                .position(|m| i64::try_from(m.handle).is_ok_and(|h| h == id))
        });
    let index = by_handle.or_else(|| {
        let mut same_size = monitors
            .iter()
            .enumerate()
            .filter(|(_, m)| m.width == capture.width && m.height == capture.height);
        match (same_size.next(), same_size.next()) {
            (Some((i, _)), None) => Some(i),
            _ => None,
        }
    })?;
    u8::try_from(index).ok()
}

/// This PC's monitors, left to right (none where there is no Windows).
pub fn local_monitors() -> Vec<Screen> {
    #[cfg(windows)]
    {
        spectra_collect::win::displays::monitors()
            .into_iter()
            .map(|m| Screen {
                handle: m.handle,
                width: m.width,
                height: m.height,
            })
            .collect()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn capture(label: &str, width: u32, height: u32) -> Capture {
        Capture {
            label: label.into(),
            width,
            height,
            seq: 1,
        }
    }

    const TWO: [Screen; 2] = [
        Screen {
            handle: 65537,
            width: 1920,
            height: 1080,
        },
        Screen {
            handle: 131073,
            width: 2560,
            height: 1440,
        },
    ];

    #[test]
    fn a_unique_resolution_names_the_monitor() {
        assert_eq!(
            streamed_index(&TWO, &capture("Screen 2", 2560, 1440)),
            Some(1)
        );
        assert_eq!(streamed_index(&TWO, &capture("", 1920, 1080)), Some(0));
        assert_eq!(streamed_index(&TWO, &capture("", 1280, 720)), None);
    }

    #[test]
    fn the_source_label_wins_over_the_resolution() {
        let twins = [
            TWO[0],
            Screen {
                handle: 7,
                ..TWO[0]
            },
        ];
        assert_eq!(
            streamed_index(&twins, &capture("screen:7:0", 1920, 1080)),
            Some(1)
        );
        // Same size and no usable label: unknown rather than a guess.
        assert_eq!(
            streamed_index(&twins, &capture("screen:99:0", 1920, 1080)),
            None
        );
        assert_eq!(
            streamed_index(&twins, &capture("window:7:0", 1920, 1080)),
            None
        );
    }

    #[test]
    fn status_reads_what_the_ui_sends() {
        let status: MediaStatus = serde_json::from_str(
            r#"{"publishing":true,"listening":false,"microphone":"chat_only",
                "screen":{"label":"screen:1:0","width":1920,"height":1080,"seq":2}}"#,
        )
        .unwrap();
        assert_eq!(status.microphone, MicrophoneState::ChatOnly);
        assert_eq!(status.screen.unwrap().seq, 2);
    }
}
