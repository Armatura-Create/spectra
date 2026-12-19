#![no_main]
//! The control channel (SSE) from the backend: framing under any chunking, then
//! event decoding. Invariant: the frames do not depend on how the network split the
//! bytes.

use libfuzzer_sys::fuzz_target;
use spectra_core::sse::{Frame, Parser};
use spectra_protocol::events::ControlEvent;

fn frames(chunks: &[&[u8]]) -> Result<Vec<Frame>, ()> {
    let mut parser = Parser::default();
    let mut out = Vec::new();
    for chunk in chunks {
        out.extend(parser.feed(chunk).map_err(|_| ())?);
    }
    Ok(out)
}

fuzz_target!(|data: &[u8]| {
    let Some((&step, stream)) = data.split_first() else {
        return;
    };
    let whole = frames(&[stream]);
    let step = usize::from(step % 16) + 1;
    let chunked = frames(&stream.chunks(step).collect::<Vec<_>>());
    assert_eq!(whole, chunked);
    for frame in whole.unwrap_or_default() {
        let _ = ControlEvent::from_sse(&frame.event, &frame.data);
    }
});
