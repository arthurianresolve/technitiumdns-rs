use std::borrow::Cow;

use tdns_policy::selector::{GroupSelector, ListenerContext, Selection};
use tdns_policy::{Action, DomainZones};
use tdns_transport::{Ingress, ListenerName};
use tdns_wire::datagram::{BlockingMode, BlockingSoa, Datagram, RecordType};

use super::{Decision, FeedRules, GroupMatch, MatchedRule, ReportSource, RuleSource, Trace};

pub struct AdvancedPolicy {
    selector: GroupSelector<usize>,
    groups: Vec<AdvancedGroup>,
    authority: BlockingSoa,
    has_patterns: bool,
}

impl AdvancedPolicy {
    pub fn new(
        selector: GroupSelector<usize>,
        groups: Vec<AdvancedGroup>,
        authority: BlockingSoa,
    ) -> Self {
        let has_patterns = groups.iter().any(|group| {
            group.domains.has_patterns()
                || group
                    .feeds
                    .iter()
                    .any(|feed| feed.kind == AdvancedFeedKind::Regex)
        });
        Self {
            selector,
            groups,
            authority,
            has_patterns,
        }
    }

    fn select(
        &self,
        listener: ListenerContext<'_>,
        ingress: Ingress,
    ) -> Option<(&AdvancedGroup, Selection)> {
        let (index, selection) = self
            .selector
            .select_with_source(listener, ingress.peer.ip())?;
        Some((self.groups.get(*index)?, selection))
    }

    pub(crate) fn decide(
        &self,
        query: &Datagram,
        input: PolicyQuery<'_>,
        recursion_available: bool,
        udp_limit: u16,
        mut trace: Option<&mut Trace>,
    ) -> Decision {
        let PolicyQuery {
            name,
            kind,
            ingress,
            listener_name,
        } = input;
        let subject = self
            .has_patterns
            .then(|| query.policy_pattern_subject())
            .flatten();
        let subject = subject.as_deref();
        // The reference replaces the DS question for allow checks, losing its listener metadata.
        let ds = kind == RecordType::DS;
        if ds
            && let Some((group, selection)) = self.select(ListenerContext::default(), ingress)
            && let GroupDecision::Allow(matched) =
                group.evaluate(name, subject, GroupCheck::Allow, trace.is_some())
        {
            if let Some(trace) = trace {
                trace.group = Some(group.describe(selection));
                trace.matched = matched;
            }
            return Decision::Allow;
        }
        let Some((group, selection)) =
            self.select(listener_context(ingress, listener_name), ingress)
        else {
            return Decision::Pass;
        };
        if let Some(trace) = trace.as_deref_mut() {
            trace.group = Some(group.describe(selection));
        }
        let check = if ds {
            GroupCheck::Block
        } else {
            GroupCheck::Both
        };
        let blocked = match group.evaluate(name, subject, check, trace.is_some()) {
            GroupDecision::Pass => return Decision::Pass,
            GroupDecision::Allow(matched) => {
                if let Some(trace) = trace {
                    trace.matched = matched;
                }
                return Decision::Allow;
            }
            GroupDecision::Block(blocked) => blocked,
        };
        let (rule_field, rule, labels) = match &blocked.rule {
            Rule::Domain("") => ("domain", "", 0),
            Rule::Domain(rule) => (
                "domain",
                *rule,
                1 + rule.bytes().filter(|byte| *byte == b'.').count(),
            ),
            Rule::Pattern(pattern) => {
                let Some((name, _, _)) = query.single_question() else {
                    return Decision::Pass;
                };
                ("regex", pattern.as_ref(), name.iter().count())
            }
        };
        let report = group.reporting.then(|| {
            let source = blocked.feed.map_or_else(String::new, |feed| {
                let source = &feed.source;
                let (mut field, value) = source.field();
                if matches!(
                    (&blocked.rule, source),
                    (Rule::Pattern(_), ReportSource::PublicUrl { .. })
                ) {
                    field = "regexBlockListUrl";
                }
                format!("; {field}={value}")
            });
            format!(
                "source=advanced-blocking-app; group={}{source}; {rule_field}={rule}",
                group.name
            )
        });
        let Some(reply) = self.authority.advanced_reply(
            query,
            labels,
            blocked.mode,
            recursion_available,
            udp_limit,
            report,
        ) else {
            return Decision::Pass;
        };
        if let Some(trace) = trace {
            trace.matched = Some(blocked.rule.describe(blocked.feed));
        }
        Decision::Block(reply)
    }
}

pub(crate) struct PolicyQuery<'a> {
    pub name: Option<&'a str>,
    pub kind: RecordType,
    pub ingress: Ingress,
    pub listener_name: Option<&'a ListenerName>,
}

fn listener_context(ingress: Ingress, name: Option<&ListenerName>) -> ListenerContext<'_> {
    let mut socket = ingress.listener;
    let mut context = ListenerContext::default();
    match name {
        Some(ListenerName::Https { host, port }) => {
            context.doh = Some((host, *port));
            socket.set_port(*port);
        }
        Some(ListenerName::Tls(host)) => context.domain = Some((host, socket.port())),
        None => {}
    }
    context.socket = Some(socket);
    context
}

pub struct AdvancedGroup {
    pub name: String,
    pub enabled: bool,
    pub reporting: bool,
    pub domains: DomainZones,
    pub mode: BlockingMode,
    pub feeds: Vec<AdvancedFeed>,
}

pub struct AdvancedFeed {
    pub rules: FeedRules,
    pub source: ReportSource,
    pub kind: AdvancedFeedKind,
    pub mode: Option<BlockingMode>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdvancedFeedKind {
    Hosts,
    Regex,
    Adblock,
}

enum GroupCheck {
    Allow,
    Block,
    Both,
}

enum GroupDecision<'a> {
    Pass,
    Allow(Option<MatchedRule>),
    Block(Blocked<'a>),
}

struct Blocked<'a> {
    rule: Rule<'a>,
    mode: &'a BlockingMode,
    feed: Option<&'a AdvancedFeed>,
}

enum Rule<'a> {
    Domain(&'a str),
    Pattern(Cow<'a, str>),
}

impl Rule<'_> {
    fn describe(&self, feed: Option<&AdvancedFeed>) -> MatchedRule {
        let (source, text) = match self {
            Self::Domain(domain) => (RuleSource::ExplicitDomain, *domain),
            Self::Pattern(pattern) => (RuleSource::ExplicitRegex, pattern.as_ref()),
        };
        MatchedRule {
            source: feed.map_or(source, |feed| RuleSource::Feed(feed.kind)),
            text: text.to_owned(),
            feed_ids: feed
                .into_iter()
                .map(|feed| feed.source.feed_id().to_owned())
                .collect(),
        }
    }
}

impl AdvancedGroup {
    fn describe(&self, selection: Selection) -> GroupMatch {
        GroupMatch {
            name: self.name.clone(),
            selection,
            enabled: self.enabled,
        }
    }

    fn evaluate<'a>(
        &'a self,
        name: Option<&'a str>,
        subject: Option<&str>,
        check: GroupCheck,
        explain: bool,
    ) -> GroupDecision<'a> {
        if !self.enabled {
            return GroupDecision::Pass;
        }
        let check_allow = !matches!(check, GroupCheck::Block);
        let check_block = !matches!(check, GroupCheck::Allow);
        if check_allow && let Some(rule) = allow_rule(&self.domains, name, subject) {
            return GroupDecision::Allow(explain.then(|| rule.describe(None)));
        }
        let explicit = check_block
            .then(|| name.and_then(|name| self.domains.find(name, Action::Block)))
            .flatten();
        let explicit_regex = check_block
            .then(|| subject.and_then(|subject| self.domains.find_pattern(subject, Action::Block)))
            .flatten();
        let mut hosts = None;
        let mut regex = None;
        let mut adblock = None;
        for feed in &self.feeds {
            let Some(rules) = feed.rules.current() else {
                continue;
            };
            if check_allow && let Some(rule) = allow_rule(&rules, name, subject) {
                return GroupDecision::Allow(explain.then(|| rule.describe(Some(feed))));
            }
            if !check_block || explicit.is_some() {
                continue;
            }
            let first = match feed.kind {
                AdvancedFeedKind::Hosts => &mut hosts,
                AdvancedFeedKind::Regex => &mut regex,
                AdvancedFeedKind::Adblock => &mut adblock,
            };
            if first.is_some() {
                continue;
            }
            let rule = match feed.kind {
                AdvancedFeedKind::Regex => subject
                    .and_then(|subject| rules.find_pattern(subject, Action::Block))
                    .map(|pattern| Rule::Pattern(Cow::Owned(pattern.to_owned()))),
                _ => name
                    .and_then(|name| {
                        rules
                            .find(name, Action::Block)
                            .map(|rule| &name[name.len() - rule.len()..])
                    })
                    .map(Rule::Domain),
            };
            if let Some(rule) = rule {
                *first = Some(Blocked {
                    rule,
                    mode: feed.mode.as_ref().unwrap_or(&self.mode),
                    feed: Some(feed),
                });
            }
        }
        let in_group = |rule| Blocked {
            rule,
            mode: &self.mode,
            feed: None,
        };
        explicit
            .map(|rule| in_group(Rule::Domain(rule)))
            .or(hosts)
            .or_else(|| {
                explicit_regex.map(|pattern| in_group(Rule::Pattern(Cow::Borrowed(pattern))))
            })
            .or(regex)
            .or(adblock)
            .map_or(GroupDecision::Pass, GroupDecision::Block)
    }
}

fn allow_rule<'a>(
    rules: &'a DomainZones,
    name: Option<&str>,
    subject: Option<&str>,
) -> Option<Rule<'a>> {
    name.and_then(|name| rules.find(name, Action::Allow))
        .map(Rule::Domain)
        .or_else(|| {
            subject
                .and_then(|subject| rules.find_pattern(subject, Action::Allow))
                .map(|pattern| Rule::Pattern(Cow::Borrowed(pattern)))
        })
}
