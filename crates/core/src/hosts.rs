//! Host names and suffix matching.

use std::collections::HashSet;

#[derive(Default, Clone)]
pub struct HostSet(HashSet<String>);

impl HostSet {
    /// One domain per line; `#` starts a comment.
    pub fn parse(text: &str) -> HostSet {
        let lines = text.lines().map(|l| l.split('#').next().unwrap_or("").trim());
        HostSet(lines.filter(|l| !l.is_empty()).map(str::to_ascii_lowercase).collect())
    }

    /// True for a listed domain and everything below it.
    pub fn covers(&self, host: &str) -> bool {
        let mut rest = host;
        loop {
            if self.0.contains(rest) {
                return true;
            }
            match rest.split_once('.') {
                Some((_, parent)) => rest = parent,
                None => return false,
            }
        }
    }
}

impl<S: AsRef<str>> FromIterator<S> for HostSet {
    fn from_iter<I: IntoIterator<Item = S>>(items: I) -> Self {
        HostSet(items.into_iter().map(|s| s.as_ref().to_ascii_lowercase()).collect())
    }
}

/// Turns what a person types or pastes into a bare domain.
pub fn normalize(input: &str) -> Option<String> {
    let s = input.trim().to_ascii_lowercase();
    let s = s.split_once("://").map_or(s.as_str(), |(_, rest)| rest);
    let s = s.split(['/', '?', '#']).next()?;
    let s = s.rsplit('@').next()?;
    let s = s.split(':').next()?.trim_end_matches('.');
    let s = s.strip_prefix("*.").unwrap_or(s);
    let s = s.strip_prefix("www.").unwrap_or(s);
    let label = |l: &str| {
        (1..=63).contains(&l.len())
            && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
            && !l.starts_with('-')
            && !l.ends_with('-')
    };
    let numeric = s.bytes().all(|c| c.is_ascii_digit() || c == b'.');
    (s.len() <= 253 && s.contains('.') && !numeric && s.split('.').all(label)).then(|| s.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suffixes_match_on_label_borders() {
        let s = HostSet::parse("isbank.com.tr # bank\n\n# note\ngov.tr");
        assert!(s.covers("isbank.com.tr") && s.covers("a.b.isbank.com.tr") && s.covers("turkiye.gov.tr"));
        assert!(!s.covers("fakeisbank.com.tr") && !s.covers("com.tr") && !s.covers("isbank.com.tr.evil.com"));
    }

    #[test]
    fn normalizes_pasted_addresses() {
        assert_eq!(normalize(" https://www.Example.com/a?b#c ").as_deref(), Some("example.com"));
        assert_eq!(normalize("user@host.example:8443/x").as_deref(), Some("host.example"));
        for bad in ["", "localhost", "1.2.3.4", "a b.com", "-x.com", "ex\nample.com", "http://"] {
            assert_eq!(normalize(bad), None, "{bad}");
        }
    }
}
