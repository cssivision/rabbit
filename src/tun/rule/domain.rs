use std::collections::HashSet;
use std::io;

use super::invalid_input;

#[derive(Default)]
pub(super) struct DomainSet {
    exact: HashSet<String>,
    suffix: HashSet<String>,
}

impl DomainSet {
    pub(super) fn insert_exact(&mut self, domain: String) {
        self.exact.insert(domain);
    }

    pub(super) fn insert_suffix(&mut self, suffix: String) {
        self.suffix.insert(suffix);
    }

    pub(super) fn insert_entry(&mut self, line: &str) -> io::Result<()> {
        if line.contains(',') {
            return Err(invalid_input("expected bare domain or .suffix"));
        }
        if line.starts_with('.') || line.starts_with("+.") {
            self.suffix.insert(parse_suffix(line)?);
        } else {
            self.exact.insert(parse_exact(line)?);
        }
        Ok(())
    }

    pub(super) fn matches(&self, host: &str) -> bool {
        if self.exact.contains(host) {
            return true;
        }
        if self.suffix.is_empty() {
            return false;
        }
        if self.suffix.contains(host) {
            return true;
        }
        let mut rest = host;
        while let Some((_, parent)) = rest.split_once('.') {
            if self.suffix.contains(parent) {
                return true;
            }
            rest = parent;
        }
        false
    }
}

pub(super) fn parse_exact(raw: &str) -> io::Result<String> {
    validate_domain(raw.trim().trim_end_matches('.'), raw)
}

pub(super) fn parse_suffix(raw: &str) -> io::Result<String> {
    let trimmed = raw.trim().trim_end_matches('.');
    let stripped = trimmed
        .strip_prefix("+.")
        .or_else(|| trimmed.strip_prefix('.'))
        .unwrap_or(trimmed);
    validate_domain(stripped, raw)
}

pub(super) fn parse_keyword(raw: &str) -> io::Result<String> {
    let kw = raw.trim().to_ascii_lowercase();
    if kw.is_empty() {
        return Err(invalid_input("empty DOMAIN-KEYWORD"));
    }
    Ok(kw)
}

pub(super) fn parse_wildcard(raw: &str) -> io::Result<String> {
    let pat = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if pat.is_empty() || pat.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(invalid_input(format!(
            "invalid DOMAIN-WILDCARD pattern {raw:?}"
        )));
    }
    Ok(pat)
}

fn validate_domain(s: &str, raw: &str) -> io::Result<String> {
    if s.is_empty() || s.bytes().any(|b| b.is_ascii_whitespace() || b == b'/') {
        return Err(invalid_input(format!("invalid domain {raw:?}")));
    }
    Ok(s.to_ascii_lowercase())
}

pub(in crate::tun) fn has_domain_suffix(host: &str, suffix: &str) -> bool {
    host == suffix
        || host
            .strip_suffix(suffix)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

pub(super) fn wildcard_match(pat: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0, 0);
    let (mut star, mut backtrack) = (None, 0);

    while t < text.len() {
        if p < pat.len() && (pat[p] == b'?' || pat[p] == text[t]) {
            p += 1;
            t += 1;
        } else if p < pat.len() && pat[p] == b'*' {
            star = Some(p);
            p += 1;
            backtrack = t;
        } else if let Some(s) = star {
            p = s + 1;
            backtrack += 1;
            t = backtrack;
        } else {
            return false;
        }
    }

    pat[p..].iter().all(|&b| b == b'*')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_set_suffix_and_wildcard_matching() {
        let mut set = DomainSet::default();
        for entry in ["exact.example.com", ".suffix.org", "+.plus.io"] {
            set.insert_entry(entry).unwrap();
        }
        assert!(set.matches("exact.example.com"));
        assert!(!set.matches("sub.exact.example.com"));
        assert!(set.matches("suffix.org"));
        assert!(set.matches("a.b.suffix.org"));
        assert!(!set.matches("badsuffix.org"));
        assert!(set.matches("plus.io"));
        assert!(set.matches("sub.plus.io"));
        assert!(set.insert_entry("DOMAIN,foo.com").is_err());

        assert!(wildcard_match(
            b"*.*.cdn-?.example.net",
            b"edge.img.cdn-a.example.net"
        ));
        assert!(!wildcard_match(
            b"*.*.cdn-?.example.net",
            b"edge.img.cdn-ab.example.net"
        ));
        assert!(wildcard_match(b"**a*b**", b"xxayybzz"));
        assert!(!wildcard_match(b"a?c", b"ac"));
    }
}
