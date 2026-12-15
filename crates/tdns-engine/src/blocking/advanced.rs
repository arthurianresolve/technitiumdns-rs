use tdns_policy::selector::{GroupSelector, ListenerContext};
use tdns_policy::{Action, DomainZones};
use tdns_transport::{Ingress, ListenerName};
use tdns_wire::datagram::{BlockingMode, BlockingSoa, Datagram, RecordType};

use super::{Decision, FeedRules, ReportSource};

pub struct AdvancedPolicy {
    selector: GroupSelector<usize>,
    groups: Vec<AdvancedGroup>,
    authority: BlockingSoa,
}

impl AdvancedPolicy {
    pub fn new(
        selector: GroupSelector<usize>,
        groups: Vec<AdvancedGroup>,
        authority: BlockingSoa,
    ) -> Self {
        Self {
            selector,
            groups,
            authority,
        }
    }

    fn select(&self, listener: ListenerContext<'_>, ingress: Ingress) -> Option<&AdvancedGroup> {
        let index = self.selector.select(listener, ingress.peer.ip())?;
        self.groups.get(*index)
    }

    pub(crate) fn decide(
        &self,
        query: &Datagram,
        input: PolicyQuery<'_>,
        recursion_available: bool,
        udp_limit: u16,
    ) -> Decision {
        let PolicyQuery {
            name,
            kind,
            ingress,
            listener_name,
        } = input;
        // The reference replaces the DS question for allow checks, losing its listener metadata.
        let ds = kind == RecordType::DS;
        if ds
            && self
                .select(ListenerContext::default(), ingress)
                .is_some_and(|group| {
                    matches!(
                        group.evaluate(name, GroupCheck::Allow),
                        GroupDecision::Allow
                    )
                })
        {
            return Decision::Allow;
        }
        let Some(group) = self.select(listener_context(ingress, listener_name), ingress) else {
            return Decision::Pass;
        };
        let check = if ds {
            GroupCheck::Block
        } else {
            GroupCheck::Both
        };
        let blocked = match group.evaluate(name, check) {
            GroupDecision::Pass => return Decision::Pass,
            GroupDecision::Allow => return Decision::Allow,
            GroupDecision::Block(blocked) => blocked,
        };
        let rule = &name[name.len() - blocked.length..];
        let labels = if rule.is_empty() {
            0
        } else {
            1 + rule.bytes().filter(|byte| *byte == b'.').count()
        };
        let report = group.reporting.then(|| {
            let source = blocked.source.map_or_else(String::new, |source| {
                let (field, value) = source.field();
                format!("; {field}={value}")
            });
            format!(
                "source=advanced-blocking-app; group={}{source}; domain={rule}",
                group.name
            )
        });
        self.authority
            .advanced_reply(
                query,
                labels,
                blocked.mode,
                recursion_available,
                udp_limit,
                report,
            )
            .map_or(Decision::Pass, Decision::Block)
    }
}

pub(crate) struct PolicyQuery<'a> {
    pub name: &'a str,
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
    pub adblock: bool,
    pub mode: Option<BlockingMode>,
}

enum GroupCheck {
    Allow,
    Block,
    Both,
}

enum GroupDecision<'a> {
    Pass,
    Allow,
    Block(Blocked<'a>),
}

struct Blocked<'a> {
    length: usize,
    mode: &'a BlockingMode,
    source: Option<&'a ReportSource>,
}

impl AdvancedGroup {
    fn evaluate(&self, name: &str, check: GroupCheck) -> GroupDecision<'_> {
        if !self.enabled {
            return GroupDecision::Pass;
        }
        let check_allow = !matches!(check, GroupCheck::Block);
        let check_block = !matches!(check, GroupCheck::Allow);
        if check_allow && self.domains.find(name, Action::Allow).is_some() {
            return GroupDecision::Allow;
        }
        let explicit = check_block
            .then(|| self.domains.find(name, Action::Block))
            .flatten();
        let mut hosts = None;
        let mut adblock = None;
        for feed in &self.feeds {
            let Some(rules) = feed.rules.current() else {
                continue;
            };
            if check_allow && rules.find(name, Action::Allow).is_some() {
                return GroupDecision::Allow;
            }
            if !check_block || explicit.is_some() {
                continue;
            }
            let first = if feed.adblock {
                &mut adblock
            } else {
                &mut hosts
            };
            if first.is_none()
                && let Some(rule) = rules.find(name, Action::Block)
            {
                *first = Some(Blocked {
                    length: rule.len(),
                    mode: feed.mode.as_ref().unwrap_or(&self.mode),
                    source: Some(&feed.source),
                });
            }
        }
        explicit
            .map(|rule| Blocked {
                length: rule.len(),
                mode: &self.mode,
                source: None,
            })
            .or(hosts)
            .or(adblock)
            .map_or(GroupDecision::Pass, GroupDecision::Block)
    }
}
