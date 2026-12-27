//! Policy-only diagnostics. Neither authority lookup nor recursion is reachable here.

use std::io;

use tdns_policy::selector::Selection;
use tdns_transport::{Ingress, ListenerName};
use tdns_wire::datagram::{DNSClass, Datagram, ResponseCode};

use super::{AdvancedFeedKind, Decision, ReportSource};
use crate::{Dispatcher, Lookup, Resolve, query_type_error, truncate_any};

/// Bound the work of one offline check, including validation of unused targets.
pub const MAX_POLICY_TARGETS: usize = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verdict {
    ClientDenied,
    Truncate,
    Pass,
    Allow,
    Block,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuleSource {
    Core,
    ExplicitDomain,
    ExplicitRegex,
    Feed(AdvancedFeedKind),
}

/// Contains operator-private data. Callers must opt in before disclosing it.
pub struct MatchedRule {
    pub source: RuleSource,
    pub text: String,
    pub feed_ids: Vec<String>,
}

impl MatchedRule {
    pub(super) fn core<'a>(
        rule: &str,
        sources: impl IntoIterator<Item = &'a ReportSource>,
    ) -> Self {
        Self {
            source: RuleSource::Core,
            text: rule.to_owned(),
            feed_ids: sources
                .into_iter()
                .map(|source| source.feed_id().to_owned())
                .collect(),
        }
    }
}

/// The group actually consulted, including a disabled group or a policy miss.
pub struct GroupMatch {
    pub name: String,
    pub selection: Selection,
    pub enabled: bool,
}

#[derive(Default)]
pub(crate) struct Trace {
    pub(crate) matched: Option<MatchedRule>,
    pub(super) group: Option<GroupMatch>,
}

/// Result for the original question or the first decisive supplied CNAME.
/// Counts describe only the synthesized block, before CNAME splicing or sizing.
pub struct Explanation {
    pub verdict: Verdict,
    pub targets_checked: usize,
    pub group: Option<GroupMatch>,
    pub matched: Option<MatchedRule>,
    pub block_code: Option<ResponseCode>,
    pub block_answers: usize,
    pub block_ede: usize,
}

impl<A, R, P> Dispatcher<A, R, P>
where
    A: Lookup,
    R: Resolve,
    P: Fn(Ingress) -> bool + Send + Sync,
{
    /// Evaluate recursive filtering at an assumed authority miss. No controllers,
    /// resolver calls, cache reads or upstream probes run. Supplied targets model
    /// the leading CNAMEs of a correlated, unsigned answer in wire order.
    pub fn explain_policy(
        &self,
        query: &Datagram,
        ingress: Ingress,
        listener_name: Option<&ListenerName>,
        targets: &[String],
    ) -> io::Result<Explanation> {
        let invalid = || {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected an ordinary recursive IN question and valid CNAME targets",
            )
        };
        let Some((_, DNSClass::IN, kind)) = query.single_question() else {
            return Err(invalid());
        };
        if !query.is_request()
            || !query.is_standard_query()
            || !query.recursion_desired()
            || query.is_signed()
            || query.edns_version().is_some_and(|version| version != 0)
            || query_type_error(kind, ingress.transport, false).is_some()
            || targets.len() > MAX_POLICY_TARGETS
        {
            return Err(invalid());
        }
        let targets = targets
            .iter()
            .map(|name| {
                query
                    .policy_target(name, self.udp_limit)
                    .map_err(|_| invalid())
            })
            .collect::<io::Result<Vec<_>>>()?;
        let mut result = Explanation {
            verdict: Verdict::Pass,
            targets_checked: 0,
            group: None,
            matched: None,
            block_code: None,
            block_answers: 0,
            block_ede: 0,
        };
        if !(self.recursion_policy)(ingress) {
            result.verdict = Verdict::ClientDenied;
            return Ok(result);
        }
        if truncate_any(kind, ingress.transport) {
            result.verdict = Verdict::Truncate;
            return Ok(result);
        }
        for (index, question) in std::iter::once(query).chain(&targets).enumerate() {
            let mut trace = Trace::default();
            let decision = self.blocking_decision(
                question,
                kind,
                ingress,
                listener_name,
                index != 0 || self.has_resolver,
                Some(&mut trace),
            );
            result.targets_checked = index;
            result.group = trace.group;
            result.verdict = match decision {
                Decision::Pass => continue,
                Decision::Allow => Verdict::Allow,
                Decision::Block(reply) => {
                    result.block_code = Some(reply.response_code());
                    result.block_answers = reply.answer_count();
                    result.block_ede = reply.response_ede().count();
                    Verdict::Block
                }
            };
            result.matched = trace.matched;
            break;
        }
        Ok(result)
    }
}
