//! Core list policy on the recursive path.

use tdns_policy::Action;
use tdns_wire::datagram::{BlockingSoa, Datagram, RecordType};

use crate::feeds::FeedRules;

pub enum ReportSource {
    FeedId(String),
    PublicUrl(String),
}

impl ReportSource {
    fn text(&self, domain: &str) -> String {
        let (field, value) = match self {
            Self::FeedId(value) => ("feedId", value),
            Self::PublicUrl(value) => ("blockListUrl", value),
        };
        format!("source=block-list-zone; {field}={value}; domain={domain}")
    }
}

pub struct CoreFeedPolicy {
    feeds: Vec<(FeedRules, ReportSource)>,
    authority: BlockingSoa,
    reporting: bool,
}

impl CoreFeedPolicy {
    pub fn new(feeds: Vec<(FeedRules, ReportSource)>, authority: BlockingSoa) -> Self {
        Self {
            feeds,
            authority,
            reporting: false,
        }
    }

    pub fn with_reporting(mut self, enabled: bool) -> Self {
        self.reporting = enabled;
        self
    }

    pub(crate) fn reply(
        &self,
        query: &Datagram,
        recursion_available: bool,
        udp_limit: u16,
    ) -> Option<Datagram> {
        let mut name = query.feed_name()?;
        name.make_ascii_lowercase();
        let (_, _, kind) = query.single_question()?;
        let include_source =
            self.reporting && (query.edns_version().is_some() || kind == RecordType::TXT);
        let mut most_specific = None;
        let mut sources = Vec::new();
        for (feed, source) in &self.feeds {
            let Some(rules) = feed.current() else {
                continue;
            };
            if rules.find(&name, Action::Allow).is_some() {
                return None;
            }
            let Some(rule) = rules.find(&name, Action::Block) else {
                continue;
            };
            if most_specific.is_none_or(|length| rule.len() > length) {
                most_specific = Some(rule.len());
                sources.clear();
            }
            if include_source && most_specific == Some(rule.len()) {
                sources.push(source);
            }
        }
        let length = most_specific?;
        let rule = &name[name.len() - length..];
        let parent_labels = rule.bytes().filter(|byte| *byte == b'.').count();
        let reports: Option<Vec<_>> = self.reporting.then(|| {
            sources
                .into_iter()
                .map(|source| source.text(rule))
                .collect()
        });
        self.authority.reply(
            query,
            parent_labels,
            recursion_available,
            udp_limit,
            reports.as_deref(),
        )
    }
}
