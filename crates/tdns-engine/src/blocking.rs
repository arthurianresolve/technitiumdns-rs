//! Core and Advanced Blocking policy on the recursive path.

mod advanced;
mod explain;

pub(crate) use explain::Trace;
pub use explain::{Explanation, GroupMatch, MAX_POLICY_TARGETS, MatchedRule, RuleSource, Verdict};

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

/// Identity of one configured feed. A public label affects DNS reports only.
/// Keep the local ID separate so that diagnostics never need a download URL.
#[derive(Clone)]
pub enum ReportSource {
    FeedId(String),
    PublicUrl { feed_id: String, url: String },
}

impl ReportSource {
    // Diagnostics identify the subscription independently of its public DNS label.
    fn feed_id(&self) -> &str {
        match self {
            Self::FeedId(id) | Self::PublicUrl { feed_id: id, .. } => id,
        }
    }

    fn text(&self, domain: &str) -> String {
        let (field, value) = self.field();
        format!("source=block-list-zone; {field}={value}; domain={domain}")
    }

    fn field(&self) -> (&str, &str) {
        match self {
            Self::FeedId(value) => ("feedId", value),
            Self::PublicUrl { url, .. } => ("blockListUrl", url),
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
        trace: Option<&mut Trace>,
    ) -> Decision {
        let include_source =
            self.reporting && (query.edns_version().is_some() || kind == RecordType::TXT);
        let mut most_specific = None;
        let mut sources = Vec::new();
        for (feed, source) in &self.feeds {
            let Some(rules) = feed.current() else {
                continue;
            };
            if let Some(rule) = rules.find(name, Action::Allow) {
                if let Some(trace) = trace {
                    trace.matched = Some(MatchedRule::core(rule, [source]));
                }
                return Decision::Allow;
            }
            let Some(rule) = rules.find(name, Action::Block) else {
                continue;
            };
            if most_specific.is_none_or(|length| rule.len() > length) {
                most_specific = Some(rule.len());
                sources.clear();
            }
            if (include_source || trace.is_some()) && most_specific == Some(rule.len()) {
                sources.push(source);
            }
        }
        let Some(length) = most_specific else {
            return Decision::Pass;
        };
        let rule = &name[name.len() - length..];
        let parent_labels = rule.bytes().filter(|byte| *byte == b'.').count();
        let reports: Option<Vec<_>> = self.reporting.then(|| {
            if include_source {
                sources.iter().map(|source| source.text(rule)).collect()
            } else {
                Vec::new()
            }
        });
        let Some(reply) = self.authority.reply(
            query,
            parent_labels,
            recursion_available,
            udp_limit,
            reports.as_deref(),
        ) else {
            return Decision::Pass;
        };
        if let Some(trace) = trace {
            trace.matched = Some(MatchedRule::core(rule, sources));
        }
        Decision::Block(reply)
    }
}
