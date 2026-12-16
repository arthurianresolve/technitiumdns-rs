use regex::{RegexSet, RegexSetBuilder};

use super::FeedError;

const MAX_PATTERNS: usize = 4096;
const MAX_PATTERN_BYTES: usize = 4096;
const MAX_SET_BYTES: usize = 2 * 1024 * 1024;
const MAX_DFA_BYTES: usize = 128 * 1024;

pub(super) fn compile<'a>(
    patterns: impl IntoIterator<Item = &'a str>,
) -> Result<Option<RegexSet>, FeedError> {
    let mut bounded = Vec::new();
    for pattern in patterns {
        if bounded.len() == MAX_PATTERNS || pattern.len() > MAX_PATTERN_BYTES {
            return Err(FeedError::PatternLimit);
        }
        bounded.push(pattern);
    }
    if bounded.is_empty() {
        return Ok(None);
    }
    RegexSetBuilder::new(bounded)
        .case_insensitive(true)
        .dot_matches_new_line(true)
        .size_limit(MAX_SET_BYTES)
        .dfa_size_limit(MAX_DFA_BYTES)
        .build()
        .map(Some)
        .map_err(|error| match error {
            regex::Error::CompiledTooBig(_) => FeedError::PatternLimit,
            _ => FeedError::InvalidPattern,
        })
}
