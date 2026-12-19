//! Minimal Server-Sent Events parser (WHATWG "event stream" format) for the
//! control channel. Bytes in, complete frames out; tolerant of any chunking,
//! including UTF-8 sequences split across chunks.

/// Longest line we accept; a hostile backend cannot make us buffer without bound.
pub const MAX_LINE_BYTES: usize = 64 * 1024;
/// Largest `data` of one event (all its `data:` lines): events are small JSON, and
/// `data:` lines without a blank line must not pile up without bound either.
pub const MAX_EVENT_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub id: Option<String>,
    pub event: String,
    pub data: String,
}

#[derive(Debug, Default)]
pub struct Parser {
    line: Vec<u8>,
    id: Option<String>,
    event: Option<String>,
    data: Vec<String>,
    data_bytes: usize,
}

/// A line or an event over the limits; the caller drops the stream.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("SSE line over {MAX_LINE_BYTES} bytes or event over {MAX_EVENT_BYTES} bytes")]
pub struct TooLarge;

impl Parser {
    pub fn feed(&mut self, chunk: &[u8]) -> Result<Vec<Frame>, TooLarge> {
        let mut frames = Vec::new();
        for &byte in chunk {
            if byte == b'\n' {
                let mut line = std::mem::take(&mut self.line);
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                if let Some(frame) = self.line_done(&String::from_utf8_lossy(&line))? {
                    frames.push(frame);
                }
            } else {
                if self.line.len() >= MAX_LINE_BYTES {
                    return Err(TooLarge);
                }
                self.line.push(byte);
            }
        }
        Ok(frames)
    }

    fn line_done(&mut self, line: &str) -> Result<Option<Frame>, TooLarge> {
        if line.is_empty() {
            // Blank line dispatches the event (if it has data or a name).
            let has_content = !self.data.is_empty() || self.event.is_some();
            let frame = Frame {
                id: self.id.take(),
                event: self.event.take().unwrap_or_else(|| "message".into()),
                data: std::mem::take(&mut self.data).join("\n"),
            };
            self.data_bytes = 0;
            return Ok(has_content.then_some(frame));
        }
        if line.starts_with(':') {
            return Ok(None); // comment / keep-alive
        }
        let (field, value) = match line.split_once(':') {
            Some((field, value)) => (field, value.strip_prefix(' ').unwrap_or(value)),
            None => (line, ""),
        };
        match field {
            "id" => self.id = Some(value.to_owned()),
            "event" => self.event = Some(value.to_owned()),
            "data" => {
                self.data_bytes += value.len() + 1;
                if self.data_bytes > MAX_EVENT_BYTES {
                    return Err(TooLarge);
                }
                self.data.push(value.to_owned());
            }
            _ => {} // `retry` and unknown fields are ignored
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_frames_across_arbitrary_chunks() {
        let stream = "id: 1\r\nevent: admin_joined\ndata: {\"display_name\":\"Алекс\"}\n\n: keep-alive\n\nevent: ping\ndata: {}\n\n";
        let bytes = stream.as_bytes();
        // Every possible split point, including inside the Cyrillic UTF-8 bytes.
        for split in 0..bytes.len() {
            let mut parser = Parser::default();
            let mut frames = parser.feed(&bytes[..split]).unwrap();
            frames.extend(parser.feed(&bytes[split..]).unwrap());
            assert_eq!(frames.len(), 2, "split at {split}");
            assert_eq!(frames[0].id.as_deref(), Some("1"));
            assert_eq!(frames[0].event, "admin_joined");
            assert_eq!(frames[0].data, r#"{"display_name":"Алекс"}"#);
            assert_eq!(
                frames[1],
                Frame {
                    id: None,
                    event: "ping".into(),
                    data: "{}".into()
                }
            );
        }
    }

    #[test]
    fn multiline_data_and_defaults() {
        let mut parser = Parser::default();
        let frames = parser.feed(b"data: a\ndata: b\n\n").unwrap();
        assert_eq!(
            frames,
            [Frame {
                id: None,
                event: "message".into(),
                data: "a\nb".into()
            }]
        );
    }

    #[test]
    fn rejects_unbounded_lines() {
        let mut parser = Parser::default();
        assert_eq!(parser.feed(&vec![b'x'; MAX_LINE_BYTES + 1]), Err(TooLarge));
    }

    #[test]
    fn rejects_data_lines_that_never_end_an_event() {
        let line = format!("data: {}\n", "x".repeat(1000));
        let mut parser = Parser::default();
        let mut sent = 0;
        let result = loop {
            match parser.feed(line.as_bytes()) {
                Ok(frames) => assert!(frames.is_empty()),
                Err(e) => break e,
            }
            sent += line.len();
            assert!(sent <= 2 * MAX_EVENT_BYTES, "data piled up without bound");
        };
        assert_eq!(result, TooLarge);

        // Events under the limit, one after another, are fine.
        let mut parser = Parser::default();
        for _ in 0..1000 {
            let frames = parser.feed(format!("{line}\n").as_bytes()).unwrap();
            assert_eq!(frames.len(), 1);
        }
    }
}
