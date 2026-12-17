//! Observe only this worker's terminal response. Validation stays in Hickory.
//! A DS mismatch can refine a failure but can never confer trust.
use super::{Answer, Backend, Failure, Key};
use hickory_resolver::proto::{
    dnssec::rdata::{DNSKEY, DS},
    op::{DnsResponse, Message, Query, ResponseCode},
    rr::{RecordType, rdata::opt::EdnsCode},
};
use std::sync::{Arc, Mutex};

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
    keys: Vec<DNSKEY>,
    delegations: Vec<DS>,
    ambiguous: bool,
}

impl Evidence {
    pub(super) fn observe(&mut self, response: &DnsResponse) {
        let question = &self.question;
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

pub(super) async fn lookup(backend: &Backend, key: &Key) -> Result<Answer, Failure> {
    let trace = Arc::new(Mutex::new(Evidence {
        question: key.query.clone(),
        answer: None,
        keys: Vec::new(),
        delegations: Vec::new(),
        ambiguous: false,
    }));
    let result = TRACE.scope(trace.clone(), backend.request(key)).await;
    let checked = backend.validate && !key.unchecked;
    // A poisoned observer cannot supply trustworthy diagnostic evidence.
    let mut observed = trace.lock().map_err(|_| Failure::Upstream)?;
    let leaf = observed.answer.take().filter(|_| !observed.ambiguous);
    let mut answer = match result {
        Ok(message) => Answer::new(key, message, checked)?,
        Err(Failure::Bogus) if checked => {
            let raw = leaf.as_ref().ok_or(Failure::Bogus)?;
            // Retain a short, isolated failure for checked clients. CD may
            // inspect only the exact RRset, never unrelated data or glue.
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
            let mut answer = Answer::new(key, raw.clone(), false)?;
            answer.diagnostic = Some(observed.bogus_code(&key.query));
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
    Ok(answer)
}
