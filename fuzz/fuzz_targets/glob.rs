#![no_main]
//! `*`/`?` patterns from backend rules against paths from the player's PC: must stay
//! linear (no exponential backtracking) and agree with a simple reference matcher.

use libfuzzer_sys::fuzz_target;

/// Obviously correct (and slow) reference: dynamic programming over chars.
fn reference(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().flat_map(char::to_lowercase).collect();
    let t: Vec<char> = text.chars().flat_map(char::to_lowercase).collect();
    let mut row = vec![false; t.len() + 1];
    row[0] = true;
    for &pc in &p {
        let mut next = vec![false; t.len() + 1];
        if pc == '*' {
            let mut any = false;
            for i in 0..=t.len() {
                any |= row[i];
                next[i] = any;
            }
        } else {
            for i in 0..t.len() {
                next[i + 1] = row[i] && (pc == '?' || pc == t[i]);
            }
        }
        row = next;
    }
    row[t.len()]
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    // `pattern \0 text`
    let Some((pattern, text)) = text.split_once('\0') else {
        return;
    };
    let fast = spectra_rules::glob::matches(pattern, text);
    if pattern.len() <= 64 && text.len() <= 256 {
        assert_eq!(fast, reference(pattern, text), "{pattern:?} vs {text:?}");
    }
});
