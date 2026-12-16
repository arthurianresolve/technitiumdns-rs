//! Validation diagnostics for one worker's exact IN A lookup. No shared packet tap.
//! The validator alone decides trust. A DS comparison only refines a bogus error.
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use futures_util::{Stream, TryStreamExt};
use hickory_resolver::config::ConnectionConfig;
use hickory_resolver::net::{DnsHandle, NetError, runtime::TokioRuntimeProvider};
use hickory_resolver::proto::{
    dnssec::{
        Proof,
        rdata::{DNSKEY, DS, RRSIG},
    },
    op::{DnsRequest, DnsResponse, Edns, Message, Query, ResponseCode},
    rr::{
        RData, Record, RecordType,
        rdata::opt::{EdnsCode, EdnsOption},
    },
};
use hickory_resolver::{ConnectionProvider, PoolContext};

use super::{BoundProvider, dnssec_answer};
use crate::require;

#[derive(Default)]
struct Evidence {
    answer: Option<Message>,
    keys: Vec<DNSKEY>,
    delegations: Vec<DS>,
    ambiguous: bool,
}

impl Evidence {
    fn observe(&mut self, question: &Query, response: &DnsResponse) {
        let [query] = response.queries.as_slice() else {
            return;
        };
        if query.name() != question.name()
            || query.query_class() != question.query_class()
            || response.metadata.truncation
            || response.metadata.response_code != ResponseCode::NoError
        {
            return;
        }
        // Keep only the terminal RRsets for this name. Referrals are not answers.
        if query == question && !response.answers.is_empty() {
            if self.answer.is_some() || response.answers.len() > 16 {
                self.ambiguous = true;
            } else {
                self.answer = Some(response.clone().into_message());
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

#[derive(Clone)]
pub(crate) struct Provider {
    inner: BoundProvider,
    question: Query,
    check_locally: bool,
    state: Arc<Mutex<Evidence>>,
}

impl Provider {
    pub fn new(inner: BoundProvider, question: Query, check_locally: bool) -> Self {
        Self {
            inner,
            question,
            check_locally,
            state: Arc::default(),
        }
    }

    pub fn finish(
        self,
        result: Validation,
        validating: bool,
        forwarding: bool,
    ) -> io::Result<Entry> {
        let observed = self.state.lock().unwrap();
        require(!observed.ambiguous, "ambiguous terminal responses")?;
        let leaf = observed
            .answer
            .as_ref()
            .ok_or_else(|| io::Error::other("missing terminal response"))?;
        let (proof, records, diagnostic) = match result {
            Validation::Bogus if validating => (
                Proof::Bogus,
                leaf.answers.clone(),
                Some(observed.bogus_code(&self.question)),
            ),
            Validation::Bogus => return Err(io::Error::other("unexpected validation failure")),
            Validation::Returned(message) => {
                let proof = message
                    .answers
                    .iter()
                    .find(|r| r.record_type() == RecordType::A)
                    .ok_or_else(|| io::Error::other("missing validated address"))?
                    .proof;
                require(
                    if validating {
                        matches!(proof, Proof::Secure | Proof::Insecure)
                    } else {
                        proof == Proof::Indeterminate
                    },
                    "unexpected proof for active policy",
                )?;
                (proof, message.answers, None)
            }
        };
        let mut address_count = 0;
        for record in &records {
            require(
                record.name == *self.question.name()
                    && record.dns_class == self.question.query_class(),
                "unexpected owner or class",
            )?;
            match &record.data {
                RData::A(_) => address_count += 1,
                _ if matches!(proof, Proof::Secure | Proof::Bogus)
                    && record
                        .try_borrow::<RRSIG>()
                        .is_some_and(|sig| sig.data().input().type_covered == RecordType::A) => {}
                _ => return Err(io::Error::other("unsupported answer in A response")),
            }
            require(
                proof == Proof::Bogus || record.proof == proof,
                "mixed validation status",
            )?;
        }
        require(address_count == 1, "expected one terminal A")?;
        let mut authentication = None;
        let mut lifetime = records.iter().map(|r| r.ttl).min().unwrap_or_default();
        if proof == Proof::Secure {
            let mut answer = Message::query();
            answer.answers.clone_from(&records);
            let validated = dnssec_answer::authenticated_address(&answer, &self.question)?
                .ok_or_else(|| io::Error::other("missing authentication"))?;
            lifetime = lifetime.min(validated.ttl);
            let super::AnswerData::AuthenticatedAddress {
                authentication: status,
                ..
            } = validated.data
            else {
                return Err(io::Error::other("missing authentication metadata"));
            };
            authentication = Some(status);
        }
        if diagnostic.is_some() {
            lifetime = lifetime.min(5);
        }
        let peer_errors = leaf
            .edns
            .as_ref()
            .map(|opt| {
                opt.options()
                    .get_all(EdnsCode::Unknown(15))
                    .into_iter()
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        Ok(Entry {
            question: self.question,
            proof,
            records,
            diagnostic,
            peer_errors,
            forwarding,
            validating,
            lifetime,
            stored: Instant::now(),
            authentication,
        })
    }
}

pub enum Validation {
    Returned(Message),
    Bogus,
}

pub struct Entry {
    question: Query,
    proof: Proof,
    records: Vec<Record>,
    diagnostic: Option<u16>,
    peer_errors: Vec<EdnsOption>,
    forwarding: bool,
    validating: bool,
    lifetime: u32,
    stored: Instant,
    authentication: Option<Arc<dnssec_answer::Authentication>>,
}

impl Entry {
    fn remaining(&self, now: Instant) -> Option<u32> {
        let elapsed = u32::try_from(now.checked_duration_since(self.stored)?.as_secs()).ok()?;
        let ttl = self.lifetime.checked_sub(elapsed)?;
        let ttl = match &self.authentication {
            Some(auth) => ttl.min(auth.remaining_at(dnssec_answer::unix_second())?),
            None => ttl,
        };
        (ttl > 0).then_some(ttl)
    }

    pub fn is_fresh(&self, now: Instant) -> bool {
        self.remaining(now).is_some()
    }

    pub fn reply(&self, request: &Message, fresh: bool, now: Instant) -> io::Result<Message> {
        let [question] = request.queries.as_slice() else {
            return Err(io::Error::other("expected one question"));
        };
        require(
            question == &self.question && request.metadata.recursion_desired,
            "incompatible question",
        )?;
        let remaining = self
            .remaining(now)
            .ok_or_else(|| io::Error::other("validation entry expired"))?;
        let client = request.edns.as_ref();
        let wants_signatures = client.is_some_and(|edns| edns.flags().dnssec_ok);
        let mut reply = Message::response(request.metadata.id, request.metadata.op_code);
        reply.add_query(question.clone());
        reply.metadata.recursion_desired = true;
        reply.metadata.recursion_available = true;
        reply.metadata.checking_disabled = request.metadata.checking_disabled;
        // Retain the stricter AD signalling policy for clients without AD or DO.
        reply.metadata.authentic_data =
            self.proof == Proof::Secure && (request.metadata.authentic_data || wants_signatures);
        if let Some(client) = client {
            let mut edns = Edns::new();
            edns.set_max_payload(client.max_payload().min(1232));
            edns.set_dnssec_ok(client.flags().dnssec_ok && (self.forwarding || self.validating));
            if fresh || self.diagnostic.is_some() {
                for option in &self.peer_errors {
                    edns.options_mut().insert(option.clone());
                }
            }
            let name = question.name().to_ascii();
            let name = name.trim_end_matches('.');
            if let Some(code) = self.diagnostic {
                let description = match code {
                    9 => format!("Attack detected! No SEP matching the DS found for {name}"),
                    _ => format!("Attack detected! {name} A IN"),
                };
                let mut data = code.to_be_bytes().to_vec();
                data.extend_from_slice(description.as_bytes());
                edns.options_mut().insert(EdnsOption::Unknown(15, data));
            } else if self.forwarding && !self.validating {
                edns.options_mut()
                    .insert(EdnsOption::Unknown(15, vec![0, 33]));
            }
            reply.set_edns(edns);
        }
        if self.proof == Proof::Bogus && !request.metadata.checking_disabled {
            reply.metadata.response_code = ResponseCode::ServFail;
        } else {
            for record in &self.records {
                if record.record_type() == RecordType::RRSIG && !wants_signatures {
                    continue;
                }
                let mut record = record.clone();
                record.ttl = if self.proof == Proof::Bogus {
                    // A CD response retains its upstream TTL independently of the shorter failure cache.
                    record.ttl.saturating_sub(self.lifetime - remaining)
                } else {
                    record.ttl.min(remaining)
                };
                reply.add_answer(record);
            }
        }
        Ok(reply)
    }
}

#[derive(Clone)]
pub(crate) struct Connection {
    inner: <BoundProvider as ConnectionProvider>::Conn,
    owner: Provider,
}

impl DnsHandle for Connection {
    type Response = Pin<Box<dyn Stream<Item = Result<DnsResponse, NetError>> + Send>>;
    type Runtime = TokioRuntimeProvider;

    fn send(&self, mut request: DnsRequest) -> Self::Response {
        let owner = self.owner.clone();
        if owner.check_locally {
            request.metadata.checking_disabled = true;
        }
        Box::pin(self.inner.send(request).inspect_ok(move |reply| {
            owner.state.lock().unwrap().observe(&owner.question, reply);
        }))
    }
}

impl ConnectionProvider for Provider {
    type Conn = Connection;
    type FutureConn = Pin<Box<dyn Future<Output = Result<Self::Conn, NetError>> + Send>>;
    type RuntimeProvider = TokioRuntimeProvider;

    fn new_connection(
        &self,
        ip: IpAddr,
        config: &ConnectionConfig,
        cx: &PoolContext,
    ) -> Result<Self::FutureConn, NetError> {
        let inner = self.inner.new_connection(ip, config, cx)?;
        let owner = self.clone();
        Ok(Box::pin(async move {
            Ok(Connection {
                inner: inner.await?,
                owner,
            })
        }))
    }

    fn runtime_provider(&self) -> &Self::RuntimeProvider {
        self.inner.runtime_provider()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_resolver::proto::rr::{Name, rdata::A};
    use std::time::Duration;

    fn bogus() -> (Entry, Message) {
        let name = Name::from_ascii("lab.example.com.").unwrap();
        let question = Query::query(name.clone(), RecordType::A);
        let mut request = Message::query();
        request.metadata.recursion_desired = true;
        request.add_query(question.clone());
        request.set_edns(Edns::new());
        let entry = Entry {
            question,
            proof: Proof::Bogus,
            records: vec![Record::from_rdata(
                name,
                60,
                RData::A(A(crate::FIRST_ANSWER)),
            )],
            diagnostic: Some(6),
            peer_errors: Vec::new(),
            forwarding: true,
            validating: true,
            lifetime: 5,
            stored: Instant::now(),
            authentication: None,
        };
        (entry, request)
    }

    #[test]
    fn bypass_does_not_change_the_following_checked_reply() {
        let (entry, mut request) = bogus();
        for cd in [false, true, false] {
            request.metadata.checking_disabled = cd;
            let response = entry.reply(&request, false, entry.stored).unwrap();
            assert_eq!(response.metadata.checking_disabled, cd);
            assert!(!response.metadata.authentic_data);
            assert_eq!(response.answers.len(), usize::from(cd));
            assert_eq!(
                response.metadata.response_code,
                if cd {
                    ResponseCode::NoError
                } else {
                    ResponseCode::ServFail
                }
            );
        }
    }

    #[test]
    fn failure_cache_expires_at_its_bound_and_cannot_answer_a_different_question() {
        let (entry, mut request) = bogus();
        let deadline = entry.stored + Duration::from_secs(5);
        assert!(entry.is_fresh(deadline - Duration::from_nanos(1)));
        assert!(!entry.is_fresh(deadline));
        assert!(entry.reply(&request, false, deadline).is_err());
        assert!(!entry.is_fresh(entry.stored - Duration::from_secs(1)));
        request.queries[0] = Query::query(Name::root(), RecordType::A);
        assert!(entry.reply(&request, false, entry.stored).is_err());
        assert_eq!(Evidence::default().bogus_code(&entry.question), 6);
    }
}
