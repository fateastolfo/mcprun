use std::borrow::Cow;
use std::collections::HashMap;

use aho_corasick::{AhoCorasick, MatchKind};

pub struct SecretScrubber {
    automaton: Option<AhoCorasick>,
    replacements: Vec<String>,
    keys: Vec<String>,
}

impl SecretScrubber {
    pub fn new(allowed_env_vars: &HashMap<String, String>) -> Self {
        let mut entries: Vec<(&str, &str)> = allowed_env_vars
            .iter()
            .filter(|(_, val)| !val.is_empty())
            .map(|(key, val)| (key.as_str(), val.as_str()))
            .collect();

        entries.sort_unstable_by(|a, b| a.0.cmp(b.0));

        if entries.is_empty() {
            return Self {
                automaton: None,
                replacements: Vec::new(),
                keys: Vec::new(),
            };
        }

        let mut patterns = Vec::with_capacity(entries.len());
        let mut replacements = Vec::with_capacity(entries.len());
        let mut keys = Vec::with_capacity(entries.len());

        for (key, val) in entries {
            patterns.push(val);
            replacements.push(format!("[REDACTED:{key}]"));
            keys.push(key.to_string());
        }

        let automaton = AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostLongest)
            .build(&patterns)
            .ok();

        Self {
            automaton,
            replacements,
            keys,
        }
    }

    pub fn scrub<'a>(&self, input: &'a str) -> Cow<'a, str> {
        let (scrubbed, _) = self.scrub_inner(input, false);
        scrubbed
    }

    pub fn scrub_with_counts<'a>(&self, input: &'a str) -> (Cow<'a, str>, Vec<(String, usize)>) {
        self.scrub_inner(input, true)
    }

    fn scrub_inner<'a>(
        &self,
        input: &'a str,
        collect_counts: bool,
    ) -> (Cow<'a, str>, Vec<(String, usize)>) {
        let Some(ref ac) = self.automaton else {
            return (Cow::Borrowed(input), Vec::new());
        };

        let mut matches = ac.find_iter(input).peekable();
        if matches.peek().is_none() {
            return (Cow::Borrowed(input), Vec::new());
        }

        let mut out = String::with_capacity(input.len());
        let mut last_end = 0;
        let mut counts: Vec<(usize, usize)> = Vec::new();

        for mat in matches {
            let pat_idx = mat.pattern().as_usize();
            out.push_str(&input[last_end..mat.start()]);
            out.push_str(&self.replacements[pat_idx]);
            last_end = mat.end();

            if collect_counts {
                if let Some(entry) = counts.iter_mut().find(|(idx, _)| *idx == pat_idx) {
                    entry.1 += 1;
                } else {
                    counts.push((pat_idx, 1));
                }
            }
        }

        out.push_str(&input[last_end..]);
        let key_counts = counts
            .into_iter()
            .map(|(idx, count)| (self.keys[idx].clone(), count))
            .collect();
        (Cow::Owned(out), key_counts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scrubber_from(pairs: &[(&str, &str)]) -> SecretScrubber {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        SecretScrubber::new(&map)
    }

    #[test]
    fn redacts_secret_value_with_env_name() {
        let scrubber = scrubber_from(&[("API_KEY", "supersecret123")]);
        let result = scrubber.scrub("using key supersecret123 in request");
        assert_eq!(result, "using key [REDACTED:API_KEY] in request");
        assert!(matches!(result, Cow::Owned(_)));
    }

    #[test]
    fn returns_borrowed_when_no_secret_matches() {
        let scrubber = scrubber_from(&[("API_KEY", "supersecret123")]);
        let line = "normal json-rpc payload without secrets";
        let result = scrubber.scrub(line);
        assert_eq!(result, line);
        assert!(matches!(result, Cow::Borrowed(_)));
    }

    #[test]
    fn empty_env_map_returns_borrowed() {
        let scrubber = scrubber_from(&[]);
        let line = "hello world";
        let result = scrubber.scrub(line);
        assert_eq!(result, line);
        assert!(matches!(result, Cow::Borrowed(_)));
    }

    #[test]
    fn skips_empty_secret_values() {
        let scrubber = scrubber_from(&[("EMPTY", ""), ("REAL", "secret")]);
        let result = scrubber.scrub("keep this text and secret");
        assert_eq!(result, "keep this text and [REDACTED:REAL]");

        let empty_only = scrubber_from(&[("EMPTY", "")]);
        let clean = empty_only.scrub("unchanged");
        assert_eq!(clean, "unchanged");
        assert!(matches!(clean, Cow::Borrowed(_)));
    }

    #[test]
    fn prefers_longest_overlapping_secret() {
        let scrubber = scrubber_from(&[("SHORT", "abc"), ("LONG", "abcdef")]);
        let result = scrubber.scrub("token=abcdef");
        assert_eq!(result, "token=[REDACTED:LONG]");
    }

    #[test]
    fn redacts_multiple_secrets_in_single_line() {
        let scrubber = scrubber_from(&[("FIRST", "alpha123"), ("SECOND", "beta456")]);
        let result = scrubber.scrub("a=alpha123 b=beta456 c=alpha123");
        assert_eq!(
            result,
            "a=[REDACTED:FIRST] b=[REDACTED:SECOND] c=[REDACTED:FIRST]"
        );
    }

    #[test]
    fn handles_duplicate_secret_values_deterministically() {
        let scrubber = scrubber_from(&[("ZETA_KEY", "shared_val"), ("ALPHA_KEY", "shared_val")]);
        let result = scrubber.scrub("leaked shared_val here");
        assert_eq!(result, "leaked [REDACTED:ALPHA_KEY] here");
    }

    #[test]
    fn is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<SecretScrubber>();
    }
}
