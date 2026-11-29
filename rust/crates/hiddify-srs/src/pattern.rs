use std::borrow::Cow;

use aho_corasick::AhoCorasick;
use regex::{Regex, RegexSet, RegexSetBuilder};

const REGEX_SET_SIZE_LIMIT: usize = 32 * 1024 * 1024;
const REGEX_CHUNK_SIZE: usize = 64;

enum RegexGroup {
    Set(RegexSet),
    Single(Regex),
}

pub struct RegexSetMatcher {
    groups: Vec<RegexGroup>,
}

impl RegexSetMatcher {
    pub fn new(expressions: &[String]) -> Result<Self, (usize, String)> {
        if expressions.is_empty() {
            return Ok(Self { groups: Vec::new() });
        }
        // Validate individually first so syntax errors report the exact expression index.
        for (i, expr) in expressions.iter().enumerate() {
            if let Err(err) = Regex::new(expr) {
                return Err((i, err.to_string()));
            }
        }
        if let Ok(set) = RegexSetBuilder::new(expressions)
            .size_limit(REGEX_SET_SIZE_LIMIT)
            .build()
        {
            return Ok(Self {
                groups: vec![RegexGroup::Set(set)],
            });
        }

        let mut groups = Vec::new();
        for chunk in expressions.chunks(REGEX_CHUNK_SIZE) {
            if let Ok(set) = RegexSetBuilder::new(chunk)
                .size_limit(REGEX_SET_SIZE_LIMIT)
                .build()
            {
                groups.push(RegexGroup::Set(set));
            } else {
                for expr in chunk {
                    let re = Regex::new(expr).map_err(|e| (0, e.to_string()))?;
                    groups.push(RegexGroup::Single(re));
                }
            }
        }
        Ok(Self { groups })
    }

    pub fn is_match(&self, text: &str) -> bool {
        for g in &self.groups {
            let hit = match g {
                RegexGroup::Set(set) => set.is_match(text),
                RegexGroup::Single(re) => re.is_match(text),
            };
            if hit {
                return true;
            }
        }
        false
    }

    pub fn is_match_lower(&self, text: &str) -> bool {
        if self.groups.is_empty() || text.is_empty() {
            return false;
        }
        let lowered = to_lower_cow(text);
        self.is_match(&lowered)
    }

    pub fn is_match_any<'a, I>(&self, texts: I) -> bool
    where
        I: IntoIterator<Item = &'a str>,
    {
        if self.groups.is_empty() {
            return false;
        }
        for t in texts {
            if self.is_match(t) {
                return true;
            }
        }
        false
    }
}

pub struct KeywordMatcher {
    match_empty: bool,
    ac: Option<AhoCorasick>,
}

impl KeywordMatcher {
    pub fn new(keywords: &[String]) -> Self {
        let mut match_empty = false;
        let mut non_empty: Vec<&str> = Vec::with_capacity(keywords.len());
        for kw in keywords {
            if kw.is_empty() {
                match_empty = true;
            } else {
                non_empty.push(kw.as_str());
            }
        }
        let ac = if non_empty.is_empty() {
            None
        } else {
            AhoCorasick::new(&non_empty).ok()
        };
        Self { match_empty, ac }
    }

    pub fn is_match_lower(&self, text: &str) -> bool {
        if text.is_empty() {
            return false;
        }
        if self.match_empty {
            return true;
        }
        let Some(ac) = &self.ac else {
            return false;
        };
        let lowered = to_lower_cow(text);
        ac.is_match(lowered.as_bytes())
    }
}

fn to_lower_cow(s: &str) -> Cow<'_, str> {
    if s.bytes().all(|b| b.is_ascii() && !b.is_ascii_uppercase()) {
        Cow::Borrowed(s)
    } else {
        Cow::Owned(s.to_lowercase())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regex_set_basic_and_error_index() {
        let m = RegexSetMatcher::new(&[
            r"^api\..*\.example\.com$".to_string(),
            r"\.cn$".to_string(),
        ])
        .unwrap();
        assert!(m.is_match_lower("API.v1.EXAMPLE.COM"));
        assert!(m.is_match_lower("foo.CN"));
        assert!(!m.is_match_lower("example.org"));
        assert!(!m.is_match_lower(""));

        assert!(m.is_match_any(["/usr/bin/curl", "foo.cn"]));
        assert!(!m.is_match_any(["/usr/bin/curl", "FOO.CN"]));

        let err = RegexSetMatcher::new(&["ok".to_string(), "[unclosed".to_string()])
            .err()
            .unwrap();
        assert_eq!(err.0, 1);
    }

    #[test]
    fn keyword_matcher_semantics() {
        let empty = KeywordMatcher::new(&[]);
        assert!(!empty.is_match_lower("example.com"));

        let m = KeywordMatcher::new(&["google".to_string(), "youtube".to_string()]);
        assert!(m.is_match_lower("WWW.GOOGLE.COM"));
        assert!(m.is_match_lower("m.youtube.com"));
        assert!(!m.is_match_lower("example.com"));
        assert!(!m.is_match_lower(""));

        // Uppercase keyword never matches lowercased domain, matching Go strings.Contains(strings.ToLower(host), kw).
        let upper_kw = KeywordMatcher::new(&["GOOGLE".to_string()]);
        assert!(!upper_kw.is_match_lower("www.google.com"));

        // Empty keyword matches any non-empty domain, matching Go strings.Contains(host, "").
        let has_empty = KeywordMatcher::new(&["".to_string()]);
        assert!(has_empty.is_match_lower("a.com"));
        assert!(!has_empty.is_match_lower(""));
    }
}
