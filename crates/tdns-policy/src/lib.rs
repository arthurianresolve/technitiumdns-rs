//! Domain list parsing and membership for the filtering policy.

pub mod forwarding;
mod patterns;
pub mod refresh;
pub mod selector;

use std::borrow::Cow;
use std::collections::HashSet;
use std::fmt;
use std::net::Ipv6Addr;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Allow,
    Block,
}

impl Action {
    fn opposite(self) -> Self {
        match self {
            Self::Allow => Self::Block,
            Self::Block => Self::Allow,
        }
    }
}

/// The selected list type and the action attached to ordinary entries.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FeedFormat {
    Core(Action),
    AdvancedHosts(Action),
    AdvancedAdblock,
    AdvancedRegex(Action),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FeedError {
    TooLarge,
    InvalidUtf8,
    InvalidPattern,
    PatternLimit,
}

impl fmt::Display for FeedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLarge => "feed exceeds the byte limit",
            Self::InvalidUtf8 => "feed must be UTF-8",
            Self::InvalidPattern => "invalid or unsupported blocking regular expression",
            Self::PatternLimit => "blocking regular expressions exceed resource limits",
        })
    }
}

impl std::error::Error for FeedError {}

/// The parsed queues retain source order and duplicate entries in each action.
pub struct DomainFeed {
    allowed: Vec<Box<str>>,
    blocked: Vec<Box<str>>,
    fold_query_case: bool,
    patterns: Option<(Action, regex::RegexSet)>,
}

impl DomainFeed {
    /// Parse a UTF-8 feed, optionally with a BOM.
    /// Domain feeds ignore unrecognized lines. An invalid regex rejects the revision.
    pub fn parse(bytes: &[u8], format: FeedFormat, max_bytes: usize) -> Result<Self, FeedError> {
        if bytes.len() > max_bytes {
            return Err(FeedError::TooLarge);
        }
        let text = str::from_utf8(bytes).map_err(|_| FeedError::InvalidUtf8)?;
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let mut feed = Self {
            allowed: Vec::new(),
            blocked: Vec::new(),
            fold_query_case: matches!(format, FeedFormat::Core(_)),
            patterns: None,
        };
        if let FeedFormat::AdvancedRegex(action) = format {
            let patterns = text
                .split_terminator(['\n', '\r'])
                .map(|line| line.trim_start_matches([' ', '\t']))
                .filter(|line| !line.is_empty() && !line.starts_with('#'));
            feed.patterns = patterns::compile(patterns)?.map(|set| (action, set));
            return Ok(feed);
        }
        for line in text.split_terminator(['\n', '\r']) {
            if let Some((name, action)) = parse_line(line, format) {
                match action {
                    Action::Allow => feed.allowed.push(name.into()),
                    Action::Block => feed.blocked.push(name.into()),
                }
            }
        }
        Ok(feed)
    }

    pub fn allowed(&self) -> &[Box<str>] {
        &self.allowed
    }

    pub fn blocked(&self) -> &[Box<str>] {
        &self.blocked
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.allowed.is_empty() && self.blocked.is_empty() && self.patterns.is_none()
    }

    /// Publish this feed as immutable membership sets for the two actions.
    pub fn into_zones(self) -> DomainZones {
        let (mut allow_patterns, mut block_patterns) = (None, None);
        match self.patterns {
            Some((Action::Allow, set)) => allow_patterns = Some(set),
            Some((Action::Block, set)) => block_patterns = Some(set),
            None => {}
        }
        DomainZones {
            allowed: self.allowed.into_iter().collect(),
            blocked: self.blocked.into_iter().collect(),
            fold_query_case: self.fold_query_case,
            allow_patterns,
            block_patterns,
        }
    }
}

pub struct DomainZones {
    allowed: HashSet<Box<str>>,
    blocked: HashSet<Box<str>>,
    fold_query_case: bool,
    allow_patterns: Option<regex::RegexSet>,
    block_patterns: Option<regex::RegexSet>,
}

impl DomainZones {
    /// Validate and index explicit Advanced Blocking rules as written.
    pub fn configured(allowed: Vec<String>, blocked: Vec<String>) -> Option<Self> {
        if !allowed
            .iter()
            .chain(&blocked)
            .all(|name| valid_domain(name))
        {
            return None;
        }
        Some(Self {
            allowed: allowed.into_iter().map(String::into_boxed_str).collect(),
            blocked: blocked.into_iter().map(String::into_boxed_str).collect(),
            fold_query_case: false,
            allow_patterns: None,
            block_patterns: None,
        })
    }

    pub fn with_patterns(mut self, allow: &[String], block: &[String]) -> Result<Self, FeedError> {
        self.allow_patterns = patterns::compile(allow.iter().map(String::as_str))?;
        self.block_patterns = patterns::compile(block.iter().map(String::as_str))?;
        Ok(self)
    }

    pub fn has_patterns(&self) -> bool {
        self.allow_patterns.is_some() || self.block_patterns.is_some()
    }

    pub fn find_pattern(&self, name: &str, action: Action) -> Option<&str> {
        let patterns = match action {
            Action::Allow => self.allow_patterns.as_ref()?,
            Action::Block => self.block_patterns.as_ref()?,
        };
        let index = patterns.matches(name).into_iter().next()?;
        Some(&patterns.patterns()[index])
    }

    /// Find the most specific matching rule for an unescaped presentation name.
    /// Matching uses the source format's case rules.
    pub fn find(&self, name: &str, action: Action) -> Option<&str> {
        let entries = match action {
            Action::Allow => &self.allowed,
            Action::Block => &self.blocked,
        };
        let name = if self.fold_query_case {
            ascii_fold(name)
        } else {
            Cow::Borrowed(name)
        };
        let mut suffix = name.as_ref();
        loop {
            if let Some(rule) = entries.get(suffix) {
                return Some(rule);
            }
            (_, suffix) = suffix.split_once('.')?;
        }
    }
}

fn parse_line(line: &str, format: FeedFormat) -> Option<(Cow<'_, str>, Action)> {
    match format {
        FeedFormat::Core(action) => {
            let line = line.trim_start_matches([' ', '\t', '*', '.']);
            if line.starts_with(['#', '!']) {
                return None;
            }
            if line.starts_with("||") || line.starts_with("@@||") {
                return parse_adblock(line, action)
                    .map(|(domain, action)| (ascii_fold(domain), action));
            }
            parse_hosts(line).map(|name| (name, action))
        }
        FeedFormat::AdvancedHosts(action) => {
            let line = line.trim_start_matches([' ', '\t', '*', '.']);
            parse_hosts(line).map(|name| (name, action))
        }
        FeedFormat::AdvancedAdblock => {
            parse_adblock(line.trim_start_matches([' ', '\t']), Action::Block)
                .map(|(domain, action)| (Cow::Borrowed(domain), action))
        }
        FeedFormat::AdvancedRegex(_) => None,
    }
}

fn parse_adblock(line: &str, action: Action) -> Option<(&str, Action)> {
    let (rule, action) = if let Some(rule) = line.strip_prefix("||") {
        (rule, action)
    } else {
        (line.strip_prefix("@@||")?, action.opposite())
    };
    let (domain, modifier) = rule.split_once('^').unwrap_or((rule, ""));
    let supported_modifier = modifier.is_empty()
        || (modifier.starts_with('$') && (modifier.contains("doc") || modifier.contains("all")));
    (supported_modifier && valid_domain(domain)).then_some((domain, action))
}

fn parse_hosts(line: &str) -> Option<Cow<'_, str>> {
    let mut words = line.split([' ', '\t']).filter(|word| !word.is_empty());
    let first = words.next()?;
    if first.starts_with('#') {
        return None;
    }
    let name = match words.next() {
        Some(second) if !second.starts_with('#') => {
            if !is_host_address(first) {
                return None;
            }
            second
        }
        _ => first,
    };
    let name = fold_hosts(name.trim_matches('.'));
    if matches!(
        name.as_ref(),
        "" | "localhost"
            | "localhost.localdomain"
            | "local"
            | "broadcasthost"
            | "ip6-localhost"
            | "ip6-loopback"
            | "ip6-localnet"
            | "ip6-mcastprefix"
            | "ip6-allnodes"
            | "ip6-allrouters"
            | "ip6-allhosts"
    ) || !valid_domain(&name)
        || is_host_address(&name)
    {
        return None;
    }
    Some(name)
}

fn ascii_fold(name: &str) -> Cow<'_, str> {
    if name.bytes().any(|byte| byte.is_ascii_uppercase()) {
        Cow::Owned(name.to_ascii_lowercase())
    } else {
        Cow::Borrowed(name)
    }
}

fn fold_hosts(name: &str) -> Cow<'_, str> {
    if name.is_ascii() {
        ascii_fold(name)
    } else {
        Cow::Owned(name.to_lowercase())
    }
}

fn valid_domain(name: &str) -> bool {
    name.is_empty()
        || (name.len() <= 255
            && name.split('.').all(|label| {
                label == "*"
                    || (!label.is_empty()
                        && label.len() <= 63
                        && label.bytes().all(|byte| {
                            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'/')
                        }))
            }))
}

fn is_host_address(input: &str) -> bool {
    if input.contains(':') {
        let address = match input.split_once('%') {
            Some((address, scope)) if scope.parse::<u32>().is_ok() => address,
            Some(_) => return false,
            None => input,
        };
        return address.parse::<Ipv6Addr>().is_ok();
    }
    if !input.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        return false;
    }
    // The pinned hosts reader accepts legacy one-to-four component IPv4.
    let mut parts = input.split('.').peekable();
    for index in 0..4 {
        let Some(part) = parts.next() else {
            return false;
        };
        let (digits, radix) = match part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
            Some(hex) => (hex, 16),
            None if part.starts_with('0') => (part, 8),
            None => (part, 10),
        };
        if digits.starts_with('+') {
            return false;
        }
        let Ok(value) = u32::from_str_radix(digits, radix) else {
            return false;
        };
        if parts.peek().is_none() {
            return value <= u32::MAX >> (index * 8);
        }
        if value > 255 {
            return false;
        }
    }
    false
}
