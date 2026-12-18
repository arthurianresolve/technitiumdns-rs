//! Observe only this worker's terminal response. Validation stays in Hickory.
//! A DS mismatch can refine a failure but can never confer trust.
use super::{Answer, Backend, Failure, Key};
use crate::native::reply::{Diagnostic, nsec_denial_contradicts, signed_negative_proof};
use hickory_resolver::proto::{
    dnssec::rdata::{DNSKEY, DS, RRSIG},
    op::{DnsResponse, Message, Query, ResponseCode},
    rr::{
        DNSClass, Name, Record, RecordType,
        rdata::{
            CNAME,
            opt::{EdnsCode, EdnsOption},
        },
    },
};
use std::sync::{Arc, Mutex};
use tdns_cache::ecs_cache::UpstreamEcsScope;

type Trace = Arc<Mutex<Evidence>>;
const MAX_POSITIVE_HOP_BYTES: usize = 16 * 1024;
const MAX_TERMINAL_TRACE_BYTES: usize = 32 * 1024;

fn projected_response(
    response: &DnsResponse,
    authorities: bool,
    errors: bool,
    max_bytes: usize,
) -> Option<Message> {
    // Keep only evidence used by this observer. In particular, cloning a
    // DnsResponse also clones its wire buffer, additionals and OPT payload.
    // Reject oversized packets before cloning any record data.
    if response.as_buffer().len() > max_bytes {
        return None;
    }
    let mut projected = Message::response(response.metadata.id, response.metadata.op_code);
    projected.metadata = response.metadata;
    projected.queries.extend(response.queries.iter().cloned());
    projected.answers.extend(response.answers.iter().cloned());
    if authorities {
        projected
            .authorities
            .extend(response.authorities.iter().cloned());
    }
    if errors && let Some(edns) = &response.edns {
        let mut kept = hickory_resolver::proto::op::Edns::new();
        let mut count = 0;
        for option in edns.options().get_all(EdnsCode::Unknown(15)) {
            if let EdnsOption::Unknown(15, data) = option
                && (2..=256).contains(&data.len())
            {
                kept.options_mut().insert(option.clone());
                count += 1;
                if count == 4 {
                    break;
                }
            }
        }
        if count != 0 {
            projected.set_edns(kept);
        }
    }
    (projected.to_vec().ok()?.len() <= max_bytes).then_some(projected)
}

tokio::task_local! {
    static TRACE: Trace;
}

pub(super) fn current() -> Option<Trace> {
    TRACE.try_with(Arc::clone).ok()
}

pub(super) struct Evidence {
    question: Query,
    answer: Option<Message>,
    collect_positive_hops: bool,
    positive_hops: Vec<Message>,
    positive_ambiguous: bool,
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
        if query.query_class() != question.query_class()
            || response.metadata.truncation
            || !matches!(
                response.metadata.response_code,
                ResponseCode::NoError | ResponseCode::NXDomain
            )
        {
            return;
        }
        if self.collect_positive_hops
            && query.query_type() == question.query_type()
            && response.metadata.response_code == ResponseCode::NoError
            && !response.answers.is_empty()
        {
            if self.positive_hops.len() >= 8
                || response.answers.len() > 16
                || response.authorities.len() > 16
                || self
                    .positive_hops
                    .iter()
                    .any(|old| old.queries.as_slice() == response.queries.as_slice())
            {
                self.positive_ambiguous = true;
            } else if let Some(raw) =
                projected_response(response, false, false, MAX_POSITIVE_HOP_BYTES)
            {
                self.positive_hops.push(raw);
            } else {
                self.positive_ambiguous = true;
            }
        }
        if query.name() != question.name() {
            return;
        }
        // Keep only the terminal RRsets for this name. Referrals are not answers.
        if query == question && !response.answers.is_empty() {
            if self.answer.is_some()
                || self.negative.is_some()
                || response.answers.len() > 16
                || response.authorities.len() > 16
            {
                self.ambiguous = true;
            } else if let Some(raw) =
                projected_response(response, true, true, MAX_TERMINAL_TRACE_BYTES)
            {
                self.answer = Some(raw);
            } else {
                self.ambiguous = true;
            }
        } else if query == question && response.answers.is_empty() {
            if response.authorities.len() > 16 {
                self.ambiguous = true;
                return;
            }
            let Some(raw) = projected_response(response, true, false, MAX_TERMINAL_TRACE_BYTES)
            else {
                self.ambiguous = true;
                return;
            };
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

// Hickory 0.26.4 ties its lookup's DO handling to validation. A nonvalidating
// resolver drops RRSIGs even after our provider received them with DO=1.
// Restore only signatures for exactly the accepted answer RRsets. The shared
// cache then serves DO=0 and DO=1 clients without treating the data as secure.
fn accepted_chain_names(key: &Key, answers: &[Record]) -> Option<Vec<Name>> {
    let mut names = vec![key.query.name().clone()];
    let mut current = key.query.name().clone();
    for _ in 0..=answers.len() {
        if key.query.query_type() == RecordType::CNAME {
            return answers
                .iter()
                .all(|record| record.name == current && record.record_type() == RecordType::CNAME)
                .then_some(names);
        }
        let mut aliases = answers
            .iter()
            .filter(|record| record.name == current && record.record_type() == RecordType::CNAME);
        if let Some(alias) = aliases.next() {
            if aliases.next().is_some() {
                return None;
            }
            let next = alias.try_borrow::<CNAME>()?.data().0.clone();
            if names.contains(&next) {
                return None;
            }
            names.push(next.clone());
            current = next;
            continue;
        }
        return (answers.iter().any(|record| {
            record.name == current && record.record_type() == key.query.query_type()
        }) && answers.iter().all(|record| {
            if record.name == current {
                record.record_type() == key.query.query_type()
            } else {
                names[..names.len() - 1].contains(&record.name)
                    && record.record_type() == RecordType::CNAME
            }
        }))
        .then_some(names);
    }
    None
}

fn complete_covered_rrset(
    accepted: &[Record],
    raw: &[Record],
    signature: &Record,
    covered: RecordType,
) -> bool {
    let belongs = |record: &&Record| {
        record.name == signature.name
            && record.dns_class == signature.dns_class
            && record.record_type() == covered
    };
    let accepted_count = accepted.iter().filter(&belongs).count();
    let raw_count = raw.iter().filter(&belongs).count();
    accepted_count != 0
        && accepted_count == raw_count
        && accepted.iter().filter(belongs).all(|member| {
            let count = |records: &[Record]| {
                records
                    .iter()
                    .filter(|record| {
                        record.name == signature.name
                            && record.dns_class == signature.dns_class
                            && record.record_type() == covered
                            && record.data == member.data
                    })
                    .count()
            };
            count(accepted) == count(raw)
        })
}

fn restore_unvalidated_signatures(
    key: &Key,
    accepted: &mut Message,
    raw_hops: &[Message],
    checked: bool,
) {
    if checked
        || key.query.query_class() != DNSClass::IN
        || key.query.query_type() == RecordType::RRSIG
        || accepted.metadata.response_code != ResponseCode::NoError
        || accepted.queries.as_slice() != std::slice::from_ref(&key.query)
        || accepted.answers.is_empty()
        || accepted.answers.len() > 16
        || accepted.authorities.len() > 16
        || accepted
            .answers
            .iter()
            .any(|record| record.record_type() == RecordType::RRSIG)
    {
        return;
    }
    let Some(chain_names) = accepted_chain_names(key, &accepted.answers) else {
        return;
    };
    if accepted
        .answers
        .iter()
        .any(|record| record.dns_class != key.query.query_class())
    {
        return;
    }
    let raw_data: Vec<_> = raw_hops
        .iter()
        .flat_map(|raw| raw.answers.iter())
        .filter(|record| record.record_type() != RecordType::RRSIG)
        .collect();
    if raw_hops.is_empty()
        || raw_hops.len() > 8
        || raw_data.len() != accepted.answers.len()
        || raw_hops.iter().enumerate().any(|(index, raw)| {
            raw.metadata.response_code != ResponseCode::NoError
                || raw.metadata.truncation
                || raw.answers.is_empty()
                || raw.answers.len() > 16
                || raw_hops[..index]
                    .iter()
                    .any(|older| older.queries == raw.queries)
                || !matches!(raw.queries.as_slice(), [query]
                    if query.query_type() == key.query.query_type()
                        && query.query_class() == key.query.query_class()
                        && chain_names.contains(query.name()))
        })
    {
        return;
    }
    // The full unsigned answer multiset must match across all observed hops.
    // Hickory may reorder records, so consume each raw record exactly once.
    let mut matched = [false; 16];
    for record in &accepted.answers {
        let Some((index, _)) = raw_data.iter().enumerate().find(|(index, candidate)| {
            !matched[*index]
                && candidate.name == record.name
                && candidate.dns_class == record.dns_class
                && candidate.record_type() == record.record_type()
                && candidate.data == record.data
        }) else {
            return;
        };
        matched[index] = true;
    }
    let mut signatures = Vec::new();
    for raw in raw_hops {
        for record in &raw.answers {
            if record.record_type() != RecordType::RRSIG {
                continue;
            }
            let Some(signature) = record.try_borrow::<RRSIG>() else {
                return;
            };
            if !complete_covered_rrset(
                &accepted.answers,
                &raw.answers,
                record,
                signature.data().input().type_covered,
            ) || signatures.len() >= 16
            {
                return;
            }
            signatures.push(record.clone());
        }
    }
    accepted.answers.extend(signatures);
}

pub(super) async fn lookup(backend: &Backend, key: &Key) -> Result<Answer, Failure> {
    let checked = backend.validate && !key.unchecked;
    let trace = Arc::new(Mutex::new(Evidence {
        question: key.query.clone(),
        answer: None,
        collect_positive_hops: !checked && matches!(backend.normal, super::Client::Forward(_)),
        positive_hops: Vec::new(),
        positive_ambiguous: false,
        negative: None,
        keys: Vec::new(),
        delegations: Vec::new(),
        ambiguous: false,
        ecs_scope: None,
    }));
    let result = TRACE.scope(trace.clone(), backend.request(key)).await;
    // A poisoned observer cannot supply trustworthy diagnostic evidence.
    let mut observed = trace.lock().map_err(|_| Failure::Upstream)?;
    let leaf = observed.answer.take().filter(|_| !observed.ambiguous);
    let negative = observed.negative.take().filter(|_| !observed.ambiguous);
    let positive_hops = if observed.positive_ambiguous {
        Vec::new()
    } else {
        std::mem::take(&mut observed.positive_hops)
    };
    let mut answer = match result {
        Ok(mut result) => {
            if result.terminal_negative.is_none() {
                restore_unvalidated_signatures(key, &mut result.message, &positive_hops, checked);
            }
            let mut answer = Answer::new_with_terminal(
                key,
                result.message,
                checked,
                result.terminal_negative.as_ref(),
            )?;
            if !result.cacheable {
                answer.ttl = 0;
                answer.stale_allowed = false;
            }
            answer
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_resolver::proto::{
        dnssec::{
            Algorithm,
            rdata::{DNSSECRData, sig::SigInput},
        },
        op::OpCode,
        rr::{
            Name, RData, Record, SerialNumber,
            rdata::{A, CNAME, TXT},
        },
    };
    use std::net::Ipv4Addr;

    fn signed_leaf() -> (Key, Message, Message) {
        let name = Name::from_ascii("ecs.lab.example.").unwrap();
        let query = Query::query(name.clone(), RecordType::A);
        let key = Key {
            route: 0,
            generation: 0,
            query: query.clone(),
            unchecked: true,
            ecs: None,
            client_source: None,
        };
        let mut accepted = Message::response(0, OpCode::Query);
        accepted.add_query(query);
        accepted.add_answer(Record::from_rdata(
            name.clone(),
            60,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 77))),
        ));
        let mut raw = accepted.clone();
        raw.add_answer(Record::from_rdata(
            name.clone(),
            60,
            RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(
                SigInput {
                    type_covered: RecordType::A,
                    algorithm: Algorithm::ED25519,
                    num_labels: name.num_labels(),
                    original_ttl: 60,
                    sig_expiration: SerialNumber::new(120),
                    sig_inception: SerialNumber::new(1),
                    key_tag: 1,
                    signer_name: Name::from_ascii("lab.example.").unwrap(),
                },
                vec![0x42; 64],
            ))),
        ));
        (key, accepted, raw)
    }

    fn trace_for(question: Query) -> Evidence {
        Evidence {
            question,
            answer: None,
            collect_positive_hops: true,
            positive_hops: Vec::new(),
            positive_ambiguous: false,
            negative: None,
            keys: Vec::new(),
            delegations: Vec::new(),
            ambiguous: false,
            ecs_scope: None,
        }
    }

    #[test]
    fn s05_validation_003_positive_trace_projects_and_bounds_peer_payload() {
        let (key, _, mut raw) = signed_leaf();
        raw.add_additional(Record::from_rdata(
            Name::from_ascii("glue.lab.example.").unwrap(),
            60,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 88))),
        ));
        let mut edns = hickory_resolver::proto::op::Edns::new();
        edns.options_mut()
            .insert(EdnsOption::Unknown(15, vec![0, 6, b'e', b'd', b'e']));
        edns.options_mut().insert(EdnsOption::Unknown(
            65000,
            vec![0x42; MAX_POSITIVE_HOP_BYTES / 2],
        ));
        raw.set_edns(edns);
        let response = DnsResponse::from_message(raw.clone()).unwrap();
        assert!(response.as_buffer().len() <= MAX_POSITIVE_HOP_BYTES);
        let mut trace = trace_for(key.query.clone());
        trace.observe(&response);
        assert_eq!(trace.positive_hops.len(), 1);
        assert!(!trace.positive_ambiguous);
        let hop = &trace.positive_hops[0];
        assert!(hop.additionals.is_empty());
        assert!(hop.edns.is_none());
        assert!(hop.to_vec().unwrap().len() <= MAX_POSITIVE_HOP_BYTES);
        let leaf = trace.answer.as_ref().unwrap();
        assert!(leaf.additionals.is_empty());
        let options = leaf
            .edns
            .as_ref()
            .unwrap()
            .options()
            .get_all(EdnsCode::Unknown(15));
        assert_eq!(options.len(), 1);
        assert!(leaf.to_vec().unwrap().len() <= MAX_TERMINAL_TRACE_BYTES);

        raw.edns
            .as_mut()
            .unwrap()
            .options_mut()
            .insert(EdnsOption::Unknown(
                65001,
                vec![0x43; MAX_POSITIVE_HOP_BYTES],
            ));
        let oversized_ancillary = DnsResponse::from_message(raw).unwrap();
        assert!(oversized_ancillary.as_buffer().len() > MAX_POSITIVE_HOP_BYTES);
        let mut trace = trace_for(key.query.clone());
        trace.observe(&oversized_ancillary);
        assert!(trace.positive_hops.is_empty());
        assert!(trace.positive_ambiguous);

        let name = Name::from_ascii("large.lab.example.").unwrap();
        let query = Query::query(name.clone(), RecordType::TXT);
        let mut oversized = Message::response(0, OpCode::Query);
        oversized.add_query(query.clone());
        oversized.add_answer(Record::from_rdata(
            name,
            60,
            RData::TXT(TXT::try_new(std::iter::repeat_n(vec![b'x'; 200], 90)).unwrap()),
        ));
        let mut trace = trace_for(query);
        trace.observe(&DnsResponse::from_message(oversized).unwrap());
        assert!(trace.positive_hops.is_empty());
        assert!(trace.positive_ambiguous);
    }

    #[test]
    fn s05_ecs_001_only_unchecked_exact_leaf_restores_peer_signatures() {
        let (key, accepted, raw) = signed_leaf();
        let mut checked = key.clone();
        checked.unchecked = false;
        let mut result = accepted.clone();
        restore_unvalidated_signatures(&checked, &mut result, std::slice::from_ref(&raw), true);
        assert_eq!(result.answers.len(), 1);

        let mut changed_rrset = raw.clone();
        changed_rrset.answers[0] = Record::from_rdata(
            key.query.name().clone(),
            60,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 78))),
        );
        let mut result = accepted.clone();
        restore_unvalidated_signatures(
            &key,
            &mut result,
            std::slice::from_ref(&changed_rrset),
            false,
        );
        assert_eq!(result.answers.len(), 1);

        let mut unrelated = raw.clone();
        unrelated.answers[1].name = Name::from_ascii("other.lab.example.").unwrap();
        let mut result = accepted.clone();
        restore_unvalidated_signatures(&key, &mut result, std::slice::from_ref(&unrelated), false);
        assert_eq!(result.answers.len(), 1);

        let mut result = accepted;
        restore_unvalidated_signatures(&key, &mut result, std::slice::from_ref(&raw), false);
        assert_eq!(result.answers.len(), 2);
        assert_eq!(result.answers[1].record_type(), RecordType::RRSIG);
    }

    #[test]
    fn s05_ecs_001_unchecked_multi_address_rrset_matches_in_any_order() {
        let (key, mut accepted, _) = signed_leaf();
        accepted.add_answer(Record::from_rdata(
            key.query.name().clone(),
            60,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 78))),
        ));
        let (_, _, mut raw) = signed_leaf();
        raw.add_answer(Record::from_rdata(
            key.query.name().clone(),
            60,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 78))),
        ));
        raw.answers.swap(0, 2);
        raw.answers[0].ttl = 45;

        let mut reordered = accepted.clone();
        restore_unvalidated_signatures(&key, &mut reordered, std::slice::from_ref(&raw), false);
        assert_eq!(reordered.answers.len(), 3);
        assert_eq!(reordered.answers[2].record_type(), RecordType::RRSIG);

        raw.answers[0] = Record::from_rdata(
            key.query.name().clone(),
            60,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 79))),
        );
        let mut changed = accepted;
        restore_unvalidated_signatures(&key, &mut changed, std::slice::from_ref(&raw), false);
        assert_eq!(changed.answers.len(), 2);
    }

    #[test]
    fn s05_validation_003_rejects_signature_without_same_packet_rrset() {
        let (key, mut accepted, raw) = signed_leaf();
        let target = Name::from_ascii("target.lab.example.").unwrap();
        accepted.answers.clear();
        accepted.add_answer(Record::from_rdata(
            key.query.name().clone(),
            60,
            RData::CNAME(CNAME(target.clone())),
        ));
        accepted.add_answer(Record::from_rdata(
            target.clone(),
            60,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 77))),
        ));
        let mut alias = Message::response(0, OpCode::Query);
        alias.add_query(key.query.clone());
        alias.add_answer(accepted.answers[0].clone());
        let mut displaced = raw.answers[1].clone();
        displaced.name = target.clone();
        alias.add_answer(displaced);
        let mut terminal = Message::response(0, OpCode::Query);
        terminal.add_query(Query::query(target, RecordType::A));
        terminal.add_answer(accepted.answers[1].clone());
        restore_unvalidated_signatures(&key, &mut accepted, &[alias, terminal], false);
        assert_eq!(accepted.answers.len(), 2);
    }

    #[test]
    fn s05_validation_003_rejects_duplicate_positive_hop_observations() {
        let (key, mut accepted, first) = signed_leaf();
        accepted.add_answer(Record::from_rdata(
            key.query.name().clone(),
            60,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 78))),
        ));
        let mut second = first.clone();
        second.answers[0] = accepted.answers[1].clone();
        restore_unvalidated_signatures(&key, &mut accepted, &[first, second], false);
        assert_eq!(accepted.answers.len(), 2);
    }

    #[test]
    fn s05_validation_003_rejects_split_covered_rrset_across_hops() {
        let (key, mut accepted, raw) = signed_leaf();
        let target = Name::from_ascii("target.lab.example.").unwrap();
        let alias = Record::from_rdata(
            key.query.name().clone(),
            60,
            RData::CNAME(CNAME(target.clone())),
        );
        let mut first_address = raw.answers[0].clone();
        first_address.name = target.clone();
        let second_address = Record::from_rdata(
            target.clone(),
            60,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 78))),
        );
        accepted.answers = vec![alias.clone(), first_address.clone(), second_address.clone()];
        let mut first = Message::response(0, OpCode::Query);
        first.add_query(key.query.clone());
        first.add_answer(alias);
        first.add_answer(first_address);
        let mut signature = raw.answers[1].clone();
        signature.name = target.clone();
        first.add_answer(signature);
        let mut second = Message::response(0, OpCode::Query);
        second.add_query(Query::query(target, RecordType::A));
        second.add_answer(second_address);
        restore_unvalidated_signatures(&key, &mut accepted, &[first, second], false);
        assert_eq!(accepted.answers.len(), 3);
    }
}
