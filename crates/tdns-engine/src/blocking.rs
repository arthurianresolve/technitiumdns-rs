//! Core list policy on the recursive path.

use tdns_policy::Action;
use tdns_wire::datagram::{BlockingSoa, Datagram};

use crate::feeds::FeedRules;

pub struct CoreFeedPolicy {
    feeds: Vec<FeedRules>,
    authority: BlockingSoa,
}

impl CoreFeedPolicy {
    pub fn new(feeds: Vec<FeedRules>, authority: BlockingSoa) -> Self {
        Self { feeds, authority }
    }

    pub(crate) fn reply(
        &self,
        query: &Datagram,
        recursion_available: bool,
        udp_limit: u16,
    ) -> Option<Datagram> {
        let mut name = query.feed_name()?;
        name.make_ascii_lowercase();
        let mut most_specific = None;
        for feed in &self.feeds {
            let Some(rules) = feed.current() else {
                continue;
            };
            if rules.find(&name, Action::Allow).is_some() {
                return None;
            }
            if let Some(rule) = rules.find(&name, Action::Block)
                && most_specific.is_none_or(|length| rule.len() > length)
            {
                most_specific = Some(rule.len());
            }
        }
        let length = most_specific?;
        let rule = &name[name.len() - length..];
        let parent_labels = rule.bytes().filter(|byte| *byte == b'.').count();
        self.authority
            .nxdomain(query, parent_labels, recursion_available, udp_limit)
    }
}
