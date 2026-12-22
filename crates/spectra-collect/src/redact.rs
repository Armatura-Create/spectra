//! Secrets never leave the player's PC (D35): config lines and command-line
//! arguments that carry passwords or server tokens are redacted before they
//! enter the report.
//!
//! Policy (deliberately blunt, because cfg syntax is loose):
//! - in `.cfg` files, any line mentioning a secret keyword is replaced entirely;
//! - in command lines / launch options, the value after a secret keyword is replaced;
//! - a registry value whose name or key has a secret keyword is not read (D48).

/// Case-insensitive markers of secrets: `rcon_password`, `sv_password`,
/// `password`, `sv_setsteamaccount` (game server login token, GSLT).
pub const SECRET_KEYWORDS: [&str; 2] = ["password", "setsteamaccount"];
pub const REDACTED_LINE: &str = "// [redacted by SPECTRA: line contained a secret]";
pub const REDACTED_VALUE: &str = "[redacted]";

/// Whether `text` (a line, an argument, a registry key or value name) speaks of a secret.
pub fn is_secret(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    SECRET_KEYWORDS.iter().any(|k| lower.contains(k))
}

/// Replaces every line of a cfg file that mentions a secret keyword.
pub fn cfg(text: &str) -> String {
    text.split_inclusive('\n')
        .map(|line| {
            if is_secret(line) {
                let newline = if line.ends_with("\r\n") {
                    "\r\n"
                } else if line.ends_with('\n') {
                    "\n"
                } else {
                    ""
                };
                format!("{REDACTED_LINE}{newline}")
            } else {
                line.to_owned()
            }
        })
        .collect()
}

/// Replaces the value following a secret keyword in a command line or launch
/// options (`+rcon_password "a b"` → `+rcon_password [redacted]`). Quoted values
/// spanning several words are consumed whole.
pub fn arguments(text: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut tokens = text.split_whitespace().peekable();
    while let Some(token) = tokens.next() {
        out.push(token.to_owned());
        if !is_secret(token) {
            continue;
        }
        // `-password=value` / `+password:value` forms.
        if let Some(split) = token.find(['=', ':'])
            && split + 1 < token.len()
        {
            if let Some(last) = out.last_mut() {
                *last = format!("{}{REDACTED_VALUE}", &token[..=split]);
            }
            continue;
        }
        // `keyword value` form, value possibly quoted across tokens.
        if let Some(value) = tokens.next() {
            let mut quoted = value.starts_with('"') && !(value.len() > 1 && value.ends_with('"'));
            while quoted {
                match tokens.next() {
                    Some(t) => quoted = !t.ends_with('"'),
                    None => break,
                }
            }
            out.push(REDACTED_VALUE.into());
        }
    }
    out.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cfg_lines_with_secrets_are_replaced_entirely() {
        let input = "rcon_password \"ab;cd\" ; bind x jump\nsv_password \"a//b\"\nbind k \"rcon_password hunter2\"\nalias go \"sv_setsteamaccount TOKEN\"\nPassword x\nname \"Player\"\r\nbind w +forward";
        let out = cfg(input);
        for secret in ["ab;cd", "a//b", "hunter2", "TOKEN", "Password x"] {
            assert!(!out.contains(secret), "{secret} leaked: {out}");
        }
        assert!(
            out.contains("name \"Player\"\r\n") && out.ends_with("bind w +forward"),
            "{out}"
        );
        assert_eq!(out.lines().count(), input.lines().count());
    }

    #[test]
    fn argument_values_are_replaced_and_flags_kept() {
        let cases = [
            (
                "cs2.exe -insecure +rcon_password hunter2 -novid",
                "cs2.exe -insecure +rcon_password [redacted] -novid",
            ),
            (
                "+password \"two words\" -console",
                "+password [redacted] -console",
            ),
            (
                "-password=abc +sv_setsteamaccount ABCDEF",
                "-password=[redacted] +sv_setsteamaccount [redacted]",
            ),
            ("+sv_password \"unterminated", "+sv_password [redacted]"),
            ("-novid -insecure", "-novid -insecure"),
        ];
        for (input, expected) in cases {
            assert_eq!(arguments(input), expected, "{input}");
        }
    }
}
