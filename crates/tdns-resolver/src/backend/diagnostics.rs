//! Observe only this worker's terminal response. Validation stays in Hickory.
//! A DS mismatch can refine a failure but can never confer trust.
use super::{Answer, Backend, Failure, Key};
use crate::native::reply::{Diagnostic, nsec_denial_contradicts, signed_negative_proof};
use hickory_resolver::proto::{
    dnssec::rdata::{DNSKEY, DS},
    op::{DnsResponse, Message, Query, ResponseCode},
    rr::{RecordType, rdata::opt::EdnsCode},
};
use std::sync::{Arc, Mutex};
use tdns_cache::ecs_cache::UpstreamEcsScope;

type Trace = Arc<Mutex<Evidence>>;

tokio::task_local! {
    static TRACE: Trace;
}

pub(super) fn current() -> Option<Trace> {
    TRACE.try_with(Arc::clone).ok()
}

pub(super) struct Evidence {
    question: Query,
    answer: Option<Message>,
    negative: Option<Message>,
    keys: Vec<DNSKEY>,
    delegations: Vec<DS>,
    ambiguous: bool,
    ecs_scope: Option<UpstreamEcsScope>,
}

impl Evidence {
    pub(super) fn observe_ecs(&mut self, scope: UpstreamEcsScope) {
        self.ecs_scope = Some(match (self.ecs_scope, scope) {
            (Some(UpstreamEcsScope::Reported(old)), UpstreamEcsScope::Reported(new)) => {
                UpstreamEcsScope::Reported(old.max(new))
            }
            (Some(UpstreamEcsScope::Reported(old)), UpstreamEcsScope::Absent) => {
                UpstreamEcsScope::Reported(old)
            }
            (Some(UpstreamEcsScope::Absent), UpstreamEcsScope::Reported(new)) => {
                UpstreamEcsScope::Reported(new)
            }
            (_, UpstreamEcsScope::Absent) => UpstreamEcsScope::Absent,
            (None, UpstreamEcsScope::Reported(new)) => UpstreamEcsScope::Reported(new),
        });
    }

    pub(super) fn observe(&mut self, response: &DnsResponse) {
        let question = &self.question;
        let [query] = response.queries.as_slice() else {
            return;
        };
        if query.name() != question.name()
            || query.query_class() != question.query_class()
            || response.metadata.truncation
            || !matches!(
                response.metadata.response_code,
                ResponseCode::NoError | ResponseCode::NXDomain
            )
        {
            return;
        }
        // Keep only the terminal RRsets for this name. Referrals are not answers.
        if query == question && !response.answers.is_empty() {
            if self.answer.is_some() || self.negative.is_some() || response.answers.len() > 16 {
                self.ambiguous = true;
            } else {
                self.answer = Some(response.clone().into_message());
            }
        } else if query == question && response.answers.is_empty() {
            let raw = response.clone().into_message();
            let zone = raw
                .authorities
                .iter()
                .find(|record| record.record_type() == RecordType::SOA)
                .map(|record| &record.name);
            if raw.authorities.len() <= 16
                && signed_negative_proof(&raw)
                && zone.is_some_and(|zone| {
                    zone.zone_of(question.name())
                        && raw.authorities.iter().all(|record| {
                            zone.zone_of(&record.name)
                                && record.dns_class == question.query_class()
                                && matches!(
                                    record.record_type(),
                                    RecordType::SOA
                                        | RecordType::RRSIG
                                        | RecordType::NSEC
                                        | RecordType::NSEC3
                                )
                        })
                })
            {
                if self.answer.is_some() || self.negative.is_some() {
                    self.ambiguous = true;
                } else {
                    self.negative = Some(raw);
                }
            }
        }
        for record in &response.answers {
            if record.name != *query.name() || record.dns_class != query.query_class() {
                continue;
            }
            if self.keys.len() + self.delegations.len() >= 32 {
                self.ambiguous = true;
                return;
            }
            match query.query_type() {
                RecordType::DNSKEY => {
                    if let Some(key) = record.try_borrow::<DNSKEY>() {
                        self.keys.push(key.data().clone());
                    }
                }
                RecordType::DS => {
                    if let Some(ds) = record.try_borrow::<DS>() {
                        self.delegations.push(ds.data().clone());
                    }
                }
                _ => {}
            }
        }
    }

    fn bogus_code(&self, query: &Query) -> u16 {
        // Missing/unsupported observations, or any matching key, cannot prove a mismatch.
        if !self.delegations.is_empty()
            && !self.keys.is_empty()
            && self.delegations.iter().all(|ds| {
                self.keys
                    .iter()
                    .all(|key| matches!(ds.covers(query.name(), key), Ok(false)))
            })
        {
            9
        } else {
            6
        }
    }
}

pub(super) async fn lookup(backend: &Backend, key: &Key) -> Result<Answer, Failure> {
    let trace = Arc::new(Mutex::new(Evidence {
        question: key.query.clone(),
        answer: None,
        negative: None,
        keys: Vec::new(),
        delegations: Vec::new(),
        ambiguous: false,
        ecs_scope: None,
    }));
    let result = TRACE.scope(trace.clone(), backend.request(key)).await;
    let checked = backend.validate && !key.unchecked;
    // A poisoned observer cannot supply trustworthy diagnostic evidence.
    let mut observed = trace.lock().map_err(|_| Failure::Upstream)?;
    let leaf = observed.answer.take().filter(|_| !observed.ambiguous);
    let negative = observed.negative.take().filter(|_| !observed.ambiguous);
    let mut answer = match result {
        Ok(result) => Answer::new_with_terminal(
            key,
            result.message,
            checked,
            result.terminal_negative.as_ref(),
        )?,
        Err(Failure::Bogus) if checked => {
            // The validator alone declares failure. Retain only a bounded
            // terminal RRset or denial for a CD inspection of that failure.
            let (raw, diagnostic) = if let Some(raw) = leaf.as_ref() {
                if !raw.authorities.is_empty()
                    || !raw
                        .answers
                        .iter()
                        .any(|r| r.record_type() == key.query.query_type())
                    || raw.answers.iter().any(|r| {
                        &r.name != key.query.name()
                            || (r.record_type() != key.query.query_type()
                                && r.record_type() != RecordType::RRSIG)
                    })
                {
                    return Err(Failure::Bogus);
                }
                (raw, Diagnostic::Answer(observed.bogus_code(&key.query)))
            } else if let Some(raw) = negative.as_ref() {
                let denial = raw
                    .authorities
                    .iter()
                    .find(|record| {
                        matches!(record.record_type(), RecordType::NSEC | RecordType::NSEC3)
                    })
                    .ok_or(Failure::Bogus)?;
                (
                    raw,
                    Diagnostic::Denial {
                        owner: denial.name.clone(),
                        kind: denial.record_type(),
                        code: if nsec_denial_contradicts(raw, &key.query) {
                            12
                        } else {
                            6
                        },
                    },
                )
            } else {
                return Err(Failure::Bogus);
            };
            let mut answer = Answer::new(key, raw.clone(), false).map_err(|_| Failure::Bogus)?;
            answer.diagnostic = Some(diagnostic);
            answer.ttl = answer.ttl.min(5);
            answer.stale_allowed = false;
            answer
        }
        Err(error) => return Err(error),
    };
    if let Some(opt) = leaf.and_then(|m| m.edns) {
        for option in opt.options().get_all(EdnsCode::Unknown(15)) {
            if let hickory_resolver::proto::rr::rdata::opt::EdnsOption::Unknown(15, data) = option
                && (2..=256).contains(&data.len())
                && answer.errors.len() < 4
            {
                answer.bytes += data.len() + 4;
                answer.errors.push(option.clone());
            }
        }
    }
    answer.forwarded = matches!(backend.normal, super::Client::Forward(_));
    answer.validating = backend.validate;
    if key.ecs.is_some() {
        answer.ecs_scope = Some(
            observed
                .ecs_scope
                .or_else(|| {
                    matches!(key.query.query_type(), RecordType::DNSKEY | RecordType::DS)
                        .then_some(UpstreamEcsScope::Absent)
                })
                .ok_or(Failure::Upstream)?,
        );
    }
    Ok(answer)
}
