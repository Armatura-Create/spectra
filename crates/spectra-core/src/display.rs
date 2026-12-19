//! How the backend's address is shown before consent (DESIGN §13.4, D32): ASCII
//! as is; an internationalized domain in Unicode with its punycode next to it;
//! a label that mixes alphabets (`examplе` with a Cyrillic `е`) flagged, with the
//! odd letters marked.

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Script {
    Latin,
    Cyrillic,
    Greek,
    Other,
}

fn script(c: char) -> Option<Script> {
    if c.is_ascii_alphabetic() || ('\u{00C0}'..='\u{024F}').contains(&c) {
        Some(Script::Latin)
    } else if ('\u{0400}'..='\u{052F}').contains(&c) {
        Some(Script::Cyrillic)
    } else if ('\u{0370}'..='\u{03FF}').contains(&c) {
        Some(Script::Greek)
    } else if c.is_alphabetic() {
        Some(Script::Other)
    } else {
        None // digits, `-`, `.`
    }
}

/// A piece of the shown address; `odd` letters belong to a minority alphabet
/// of their label.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Run {
    pub text: String,
    pub odd: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DomainDisplay {
    /// What the client connects to: lowercase ASCII (punycode), with `:port`.
    pub ascii: String,
    /// The Unicode form, when it differs from `ascii`.
    pub unicode: Option<String>,
    /// Some label mixes alphabets: shown with a red warning (D32).
    pub mixed_scripts: bool,
    /// The shown form (Unicode if any), split for highlighting.
    pub runs: Vec<Run>,
}

/// Display data for `host` (lowercase ASCII, as `SessionSource` keeps it).
pub fn domain(host: &str, port: Option<u16>) -> DomainDisplay {
    let suffix = port.map(|p| format!(":{p}")).unwrap_or_default();
    let ascii = format!("{host}{suffix}");
    let (decoded, result) = idna::domain_to_unicode(host);
    let shown = if result.is_ok() && decoded != host {
        Some(decoded)
    } else {
        None
    };
    let text = shown.as_deref().unwrap_or(host);

    let mut runs: Vec<Run> = Vec::new();
    let mut mixed = false;
    let push = |c: char, odd: bool, runs: &mut Vec<Run>| match runs.last_mut() {
        Some(last) if last.odd == odd => last.text.push(c),
        _ => runs.push(Run {
            text: c.to_string(),
            odd,
        }),
    };
    for (i, label) in text.split('.').enumerate() {
        if i > 0 {
            push('.', false, &mut runs);
        }
        let scripts: Vec<Script> = label.chars().filter_map(script).collect();
        // The alphabet most letters of the label use; the others are odd.
        let main = [
            Script::Latin,
            Script::Cyrillic,
            Script::Greek,
            Script::Other,
        ]
        .into_iter()
        .max_by_key(|s| scripts.iter().filter(|x| *x == s).count());
        let label_mixed = scripts.iter().any(|s| Some(*s) != main);
        mixed |= label_mixed;
        for c in label.chars() {
            let odd = label_mixed && script(c).is_some_and(|s| Some(s) != main);
            push(c, odd, &mut runs);
        }
    }
    if !suffix.is_empty() {
        runs.push(Run {
            text: suffix,
            odd: false,
        });
    }
    DomainDisplay {
        ascii,
        unicode: shown.map(|u| format!("{u}{}", port.map(|p| format!(":{p}")).unwrap_or_default())),
        mixed_scripts: mixed,
        runs,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shown(d: &DomainDisplay) -> String {
        d.runs.iter().map(|r| r.text.as_str()).collect()
    }

    #[test]
    fn ascii_is_shown_as_is() {
        let d = domain("checks.example-league.org", None);
        assert_eq!(
            (d.ascii.as_str(), d.unicode.as_deref(), d.mixed_scripts),
            ("checks.example-league.org", None, false)
        );
        assert_eq!(d.runs.len(), 1);
        let local = domain("localhost", Some(8443));
        assert_eq!(shown(&local), "localhost:8443");
        assert_eq!(local.ascii, "localhost:8443");
    }

    #[test]
    fn idn_shows_unicode_and_punycode() {
        let d = domain("xn--80adjurfhd.xn----7sbitnb1c.xn--p1ai", None);
        assert_eq!(d.unicode.as_deref(), Some("проверка.лига-кс.рф"));
        assert!(!d.mixed_scripts, "one alphabet per label");
        assert_eq!(shown(&d), "проверка.лига-кс.рф");
    }

    #[test]
    fn mixed_alphabets_in_a_label_are_flagged_and_marked() {
        // `examplе-league` with a Cyrillic `е` (U+0435).
        let d = domain("checks.xn--example-lague-43k.org", None);
        assert!(d.mixed_scripts);
        let odd: Vec<&str> = d
            .runs
            .iter()
            .filter(|r| r.odd)
            .map(|r| r.text.as_str())
            .collect();
        assert_eq!(odd, ["\u{435}"]);
        assert_eq!(shown(&d), "checks.example-l\u{435}ague.org");
    }
}
