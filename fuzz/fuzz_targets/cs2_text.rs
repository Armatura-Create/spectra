#![no_main]
//! Text files from the CS2 folder: `trustedlaunch.cfg` (D38) and the `.cfg`/`.vcfg`
//! configs whose secrets are redacted before they enter the report (D35), plus the
//! launch options. Invariant: after redaction no line of a config mentions a secret
//! keyword, and a secret keyword in arguments is always followed by `[redacted]`.

use libfuzzer_sys::fuzz_target;
use spectra_collect::{cs2, redact};

fn is_secret(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    redact::SECRET_KEYWORDS.iter().any(|k| lower.contains(k))
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let (launches, modules) = cs2::parse_trusted_launch(text, 0);
    for module in &modules {
        assert!(module.launches >= 1 && module.launches <= launches);
    }

    let config = redact::cfg(text);
    for line in config.split_inclusive('\n') {
        if is_secret(line) {
            assert_eq!(line.trim_end_matches(['\r', '\n']), redact::REDACTED_LINE);
        }
    }

    let arguments = redact::arguments(text);
    let tokens: Vec<&str> = arguments.split(' ').collect();
    for (i, token) in tokens.iter().enumerate() {
        if !is_secret(token) {
            continue;
        }
        match token.find(['=', ':']) {
            Some(split) if split + 1 < token.len() => {
                assert_eq!(&token[split + 1..], redact::REDACTED_VALUE, "{arguments:?}");
            }
            _ => {
                if let Some(next) = tokens.get(i + 1) {
                    assert_eq!(*next, redact::REDACTED_VALUE, "{arguments:?}");
                }
            }
        }
    }
});
