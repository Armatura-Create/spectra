//! `*` / `?` wildcard matching, case-insensitive (Windows paths). Linear-time
//! backtracking over the last `*` only — no exponential blow-up on hostile patterns.

pub fn matches(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().flat_map(char::to_lowercase).collect();
    let t: Vec<char> = text.chars().flat_map(char::to_lowercase).collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None; // (pattern index after `*`, text index)
    while ti < t.len() {
        // `*` first: a `*` in the text must not consume the pattern's wildcard.
        if pi < p.len() && p[pi] == '*' {
            star = Some((pi + 1, ti));
            pi += 1;
        } else if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if let Some((after_star, matched)) = star {
            pi = after_star;
            ti = matched + 1;
            star = Some((after_star, matched + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == '*')
}

#[cfg(test)]
mod tests {
    use super::matches;

    #[test]
    fn wildcards() {
        assert!(matches(
            r"*\AppData\Local\Temp\*.exe",
            r"C:\Users\p\AppData\Local\Temp\x\LOADER.EXE"
        ));
        assert!(matches("*.dll", "dxgi.DLL"));
        assert!(matches("a?c", "abc"));
        assert!(!matches("a?c", "ac"));
        assert!(!matches("*.dll", "dxgi.dll.bak"));
        assert!(matches("*", ""));
        assert!(!matches("", "x"));
    }

    #[test]
    fn wildcards_in_the_text_are_ordinary_characters() {
        // Found by fuzzing: a `*` in a command line used to eat the pattern's `*`,
        // so `*x` did not match `*yx` and a rule could be dodged.
        assert!(matches("*x", "*yx"));
        assert!(matches("a*a*", "a*a*b"));
        assert!(matches("*cheat.exe*", "*  C:\\cheat.exe --hide"));
        assert!(!matches("a*b", "a*c"));
    }

    #[test]
    fn hostile_pattern_is_fast() {
        let pattern = "*a".repeat(50) + "b";
        let text = "a".repeat(10_000);
        let started = std::time::Instant::now();
        assert!(!matches(&pattern, &text));
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
    }
}
