//! Minimal XML scanning for documents Windows writes (AppX block maps, event
//! records): tags, attributes, text. No DTDs, no CDATA, no namespaces handling.

/// One start or end tag (`name` is `/File` for `</File>`).
pub(crate) struct Tag<'a> {
    pub name: &'a str,
    attrs: &'a str,
    pub self_closing: bool,
}

impl Tag<'_> {
    /// Attribute value with XML entities decoded.
    pub fn attr(&self, wanted: &str) -> Option<String> {
        let mut rest = self.attrs;
        loop {
            let eq = rest.find('=')?;
            let key = rest[..eq].trim();
            let after = rest[eq + 1..].trim_start();
            let quote = after.chars().next().filter(|c| *c == '"' || *c == '\'')?;
            let body = &after[1..];
            let end = body.find(quote)?;
            if key == wanted {
                return unescape(&body[..end]);
            }
            rest = &body[end + 1..];
        }
    }
}

/// Minimal tag scanner: enough for the block map and event XML (no DTDs, no CDATA).
pub(crate) struct Tags<'a> {
    rest: &'a str,
}

impl<'a> Tags<'a> {
    pub fn new(xml: &'a str) -> Self {
        Self { rest: xml }
    }

    /// Text after the last tag returned, up to the next tag, entities decoded.
    pub fn text(&self) -> Option<String> {
        let end = self.rest.find('<').unwrap_or(self.rest.len());
        unescape(&self.rest[..end])
    }
}

impl<'a> Iterator for Tags<'a> {
    type Item = Tag<'a>;

    fn next(&mut self) -> Option<Tag<'a>> {
        loop {
            let open = self.rest.find('<')?;
            let after = &self.rest[open + 1..];
            if let Some(comment) = after.strip_prefix("!--") {
                let end = comment.find("-->")?;
                self.rest = &comment[end + 3..];
                continue;
            }
            let close = after.find('>')?;
            let inner = &after[..close];
            self.rest = &after[close + 1..];
            if inner.starts_with('?') || inner.starts_with('!') {
                continue;
            }
            let self_closing = inner.ends_with('/');
            let inner = inner.trim_end_matches('/');
            let name_end = inner
                .find(|c: char| c.is_ascii_whitespace())
                .unwrap_or(inner.len());
            return Some(Tag {
                name: &inner[..name_end],
                attrs: &inner[name_end..],
                self_closing,
            });
        }
    }
}

pub(crate) fn unescape(text: &str) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let semi = after.find(';')?;
        let entity = &after[..semi];
        let c = match entity {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let code = match entity.strip_prefix("#x").or(entity.strip_prefix("#X")) {
                    Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                    None => entity.strip_prefix('#')?.parse().ok()?,
                };
                char::from_u32(code)?
            }
        };
        out.push(c);
        rest = &after[semi + 1..];
    }
    out.push_str(rest);
    Some(out)
}
