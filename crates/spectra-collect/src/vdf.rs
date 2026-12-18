//! Valve KeyValues ("VDF") text format: `libraryfolders.vdf`, `loginusers.vdf`,
//! `appmanifest_*.acf`, `localconfig.vdf`. The input is untrusted (files on the
//! player's disk), so parsing is bounded and never panics.
//!
//! ```text
//! "libraryfolders" { "0" { "path" "D:\\SteamLibrary" "apps" { "730" "123" } } }
//! ```

use thiserror::Error;

/// Deepest nesting accepted (real files use < 10).
pub const MAX_DEPTH: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Vdf {
    Str(String),
    Obj(Vec<(String, Vdf)>),
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum VdfError {
    #[error("unexpected end of input")]
    UnexpectedEnd,
    #[error("unexpected `{0}`")]
    Unexpected(char),
    #[error("nesting deeper than {MAX_DEPTH}")]
    TooDeep,
}

impl Vdf {
    /// Child by key; keys are case-insensitive in Valve files.
    pub fn get(&self, key: &str) -> Option<&Vdf> {
        match self {
            Vdf::Obj(entries) => entries
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(key))
                .map(|(_, v)| v),
            Vdf::Str(_) => None,
        }
    }

    /// Follows a path of keys.
    pub fn at(&self, path: &[&str]) -> Option<&Vdf> {
        path.iter().try_fold(self, |node, key| node.get(key))
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Vdf::Str(s) => Some(s),
            Vdf::Obj(_) => None,
        }
    }

    pub fn entries(&self) -> &[(String, Vdf)] {
        match self {
            Vdf::Obj(entries) => entries,
            Vdf::Str(_) => &[],
        }
    }
}

/// Parses a whole document into a root object.
pub fn parse(text: &str) -> Result<Vdf, VdfError> {
    let mut tokens = Tokens {
        chars: text.trim_start_matches('\u{feff}').chars().peekable(),
    };
    let entries = parse_entries(&mut tokens, 0, false)?;
    Ok(Vdf::Obj(entries))
}

fn parse_entries(
    tokens: &mut Tokens<'_>,
    depth: usize,
    nested: bool,
) -> Result<Vec<(String, Vdf)>, VdfError> {
    if depth > MAX_DEPTH {
        return Err(VdfError::TooDeep);
    }
    let mut entries = Vec::new();
    loop {
        let key = match tokens.next()? {
            None if !nested => return Ok(entries),
            None => return Err(VdfError::UnexpectedEnd),
            Some(Token::Close) if nested => return Ok(entries),
            Some(Token::Close) => return Err(VdfError::Unexpected('}')),
            Some(Token::Open) => return Err(VdfError::Unexpected('{')),
            Some(Token::Text(key)) => key,
        };
        let value = match tokens.next()? {
            Some(Token::Text(value)) => Vdf::Str(value),
            Some(Token::Open) => Vdf::Obj(parse_entries(tokens, depth + 1, true)?),
            Some(Token::Close) => return Err(VdfError::Unexpected('}')),
            None => return Err(VdfError::UnexpectedEnd),
        };
        tokens.skip_condition();
        entries.push((key, value));
    }
}

enum Token {
    Text(String),
    Open,
    Close,
}

struct Tokens<'a> {
    chars: std::iter::Peekable<std::str::Chars<'a>>,
}

impl Tokens<'_> {
    fn skip_trivia(&mut self) {
        loop {
            match self.chars.peek() {
                Some(c) if c.is_whitespace() => {
                    self.chars.next();
                }
                Some('/') => {
                    // `//` line comment (a lone `/` starts an unquoted token instead).
                    let mut lookahead = self.chars.clone();
                    lookahead.next();
                    if lookahead.peek() != Some(&'/') {
                        return;
                    }
                    for c in self.chars.by_ref() {
                        if c == '\n' {
                            break;
                        }
                    }
                }
                _ => return,
            }
        }
    }

    /// Skips a platform conditional such as `[$WIN32]` after a value.
    fn skip_condition(&mut self) {
        self.skip_trivia();
        if self.chars.peek() == Some(&'[') {
            for c in self.chars.by_ref() {
                if c == ']' {
                    break;
                }
            }
        }
    }

    fn next(&mut self) -> Result<Option<Token>, VdfError> {
        self.skip_trivia();
        let Some(c) = self.chars.next() else {
            return Ok(None);
        };
        Ok(Some(match c {
            '{' => Token::Open,
            '}' => Token::Close,
            '"' => Token::Text(self.quoted()?),
            c => {
                let mut text = String::from(c);
                while let Some(&c) = self.chars.peek() {
                    if c.is_whitespace() || c == '{' || c == '}' || c == '"' {
                        break;
                    }
                    text.push(c);
                    self.chars.next();
                }
                Token::Text(text)
            }
        }))
    }

    fn quoted(&mut self) -> Result<String, VdfError> {
        let mut text = String::new();
        loop {
            match self.chars.next().ok_or(VdfError::UnexpectedEnd)? {
                '"' => return Ok(text),
                '\\' => match self.chars.next().ok_or(VdfError::UnexpectedEnd)? {
                    'n' => text.push('\n'),
                    't' => text.push('\t'),
                    '\\' => text.push('\\'),
                    '"' => text.push('"'),
                    other => {
                        text.push('\\');
                        text.push(other);
                    }
                },
                c => text.push(c),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIBRARY_FOLDERS: &str = r#"
"libraryfolders"
{
	"0"
	{
		"path"		"C:\\Program Files (x86)\\Steam"
		"label"		""
		"apps"
		{
			"228980"		"0"
		}
	}
	"1"
	{
		"path"		"D:\\SteamLibrary"
		"apps"
		{
			"730"		"38453049213"
		}
	}
}
"#;

    #[test]
    fn parses_library_folders() {
        let doc = parse(LIBRARY_FOLDERS).unwrap();
        let root = doc.get("LibraryFolders").unwrap(); // case-insensitive
        assert_eq!(
            root.at(&["1", "path"]).and_then(Vdf::as_str),
            Some("D:\\SteamLibrary")
        );
        assert!(root.at(&["1", "apps", "730"]).is_some());
        assert_eq!(root.at(&["0", "label"]).and_then(Vdf::as_str), Some(""));
    }

    #[test]
    fn comments_conditions_unquoted_and_escapes() {
        let doc = parse("// comment\nkey { a \"x\\\"y\" [$WIN32] b c }\n").unwrap();
        assert_eq!(doc.at(&["key", "a"]).and_then(Vdf::as_str), Some("x\"y"));
        assert_eq!(doc.at(&["key", "b"]).and_then(Vdf::as_str), Some("c"));
    }

    #[test]
    fn rejects_malformed_input_without_panicking() {
        for bad in [
            "\"a\" {",
            "\"a\"",
            "}",
            "{",
            "\"a\" \"unterminated",
            "\"a\" }",
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        let deep = "a {".repeat(MAX_DEPTH + 2);
        assert_eq!(parse(&deep), Err(VdfError::TooDeep));
    }
}
