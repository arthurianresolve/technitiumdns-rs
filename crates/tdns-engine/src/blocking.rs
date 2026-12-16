//! Core and Advanced Blocking policy on the recursive path.

mod advanced;

use tdns_policy::Action;
use tdns_wire::datagram::{BlockingSoa, Datagram, RecordType};

use crate::feeds::FeedRules;

pub(crate) use advanced::PolicyQuery;
pub use advanced::{AdvancedFeed, AdvancedFeedKind, AdvancedGroup, AdvancedPolicy};

pub(crate) enum Decision {
    Pass,
    Allow,
    Block(Datagram),
}

#[derive(Clone)]
pub enum ReportSource {
    FeedId(String),
    PublicUrl(String),
}

impl ReportSource {
    fn text(&self, domain: &str) -> String {
        let (field, value) = self.field();
        format!("source=block-list-zone; {field}={value}; domain={domain}")
    }

    fn field(&self) -> (&str, &str) {
        match self {
            Self::FeedId(value) => ("feedId", value),
            Self::PublicUrl(value) => ("blockListUrl", value),
        }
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

    pub(crate) fn decide(
        &self,
        query: &Datagram,
        name: &str,
        kind: RecordType,
        recursion_available: bool,
        udp_limit: u16,
    ) -> Decision {
        let include_source =
            self.reporting && (query.edns_version().is_some() || kind == RecordType::TXT);
        let mut most_specific = None;
        let mut sources = Vec::new();
        for (feed, source) in &self.feeds {
            let Some(rules) = feed.current() else {
                continue;
            };
            if rules.find(name, Action::Allow).is_some() {
                return Decision::Allow;
            }
            let Some(rule) = rules.find(name, Action::Block) else {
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
        let Some(length) = most_specific else {
            return Decision::Pass;
        };
        let rule = &name[name.len() - length..];
        let parent_labels = rule.bytes().filter(|byte| *byte == b'.').count();
        let reports: Option<Vec<_>> = self.reporting.then(|| {
            sources
                .into_iter()
                .map(|source| source.text(rule))
                .collect()
        });
        self.authority
            .reply(
                query,
                parent_labels,
                recursion_available,
                udp_limit,
                reports.as_deref(),
            )
            .map_or(Decision::Pass, Decision::Block)
    }
}
