use super::Key;
use hickory_resolver::proto::{
    dnssec::{Proof, rdata::RRSIG},
    op::{Edns, Message, ResponseCode},
    rr::{Record, RecordType, SerialNumber, rdata::opt::EdnsOption},
};
use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use tdns_wire::datagram::Datagram;
use tokio::time::Instant;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Failure {
    Busy,
    Deadline,
    Upstream,
    Bogus,
}

pub(super) struct Answer {
    message: Message,
    pub ttl: u32,
    pub received: Instant,
    pub bytes: usize,
    secure: bool,
    pub stale_allowed: bool,
}

fn signature_limit<'a>(records: impl Iterator<Item = &'a Record>) -> Option<u32> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() as u32;
    let current = SerialNumber::new(now);
    let mut limit = u32::MAX;
    for record in records {
        if let Some(signature) = record.try_borrow::<RRSIG>() {
            let fields = signature.data().input();
            if !(current >= fields.sig_inception && current < fields.sig_expiration) {
                return None;
            }
            limit = limit
                .min(fields.sig_expiration.get().wrapping_sub(now))
                .min(fields.original_ttl);
        }
    }
    Some(limit)
}

impl Answer {
    pub fn new(key: &Key, mut message: Message, checked: bool) -> Result<Self, Failure> {
        if message.metadata.truncation
            || !matches!(
                message.metadata.response_code,
                ResponseCode::NoError | ResponseCode::NXDomain
            )
            || (!message.queries.is_empty()
                && message.queries.as_slice() != std::slice::from_ref(&key.query))
        {
            return Err(Failure::Upstream);
        }
        // Never reuse a previous client's metadata, OPT or glue.
        message.edns = None;
        message.additionals.clear();
        let records = message.answers.iter().chain(&message.authorities);
        if records
            .clone()
            .any(|r| r.dns_class != key.query.query_class())
        {
            return Err(Failure::Upstream);
        }
        if checked
            && records
                .clone()
                .any(|r| matches!(r.proof, Proof::Bogus | Proof::Indeterminate))
        {
            return Err(Failure::Bogus);
        }
        let secure = checked
            && !message.answers.is_empty()
            && records.clone().all(|r| r.proof == Proof::Secure);
        let signed = records
            .clone()
            .any(|r| r.record_type() == RecordType::RRSIG);
        let mut ttl = records.clone().map(|r| r.ttl).min().unwrap_or(0);
        if message.answers.is_empty() || message.metadata.response_code == ResponseCode::NXDomain {
            if let Some(soa) = message
                .authorities
                .iter()
                .find_map(|r| r.try_borrow::<hickory_resolver::proto::rr::rdata::SOA>())
            {
                if !soa.name().zone_of(key.query.name()) {
                    return Err(Failure::Upstream);
                }
                ttl = ttl.min(soa.data().minimum);
            } else if message
                .authorities
                .iter()
                .any(|r| r.record_type() == RecordType::NS)
            {
                return Err(Failure::Upstream);
            } else {
                ttl = 0
            }
        }
        if checked && signed {
            ttl = ttl.min(signature_limit(records).ok_or(Failure::Bogus)?);
        }
        // Avoid caching a secure result without its proof lifetime.
        if secure && !signed {
            ttl = 0
        }
        let bytes = message.to_vec().map_err(|_| Failure::Upstream)?.len();
        Ok(Self {
            message,
            ttl,
            received: Instant::now(),
            bytes,
            secure,
            stale_allowed: !signed && !checked && !key.unchecked,
        })
    }

    pub fn live(&self) -> bool {
        !self.secure
            || signature_limit(self.message.answers.iter().chain(&self.message.authorities))
                .is_some()
    }

    pub fn positive(&self) -> bool {
        self.message.metadata.response_code == ResponseCode::NoError
            && !self.message.answers.is_empty()
    }
}

pub(super) struct Hit {
    pub answer: Arc<Answer>,
    pub stale_ttl: Option<u32>,
}

pub(super) fn render(request: &Message, result: Result<Hit, Failure>) -> Option<Datagram> {
    let q = request.queries.first()?;
    let mut out = Message::response(request.metadata.id, request.metadata.op_code);
    out.add_query(q.clone());
    out.metadata.recursion_desired = true;
    out.metadata.recursion_available = true;
    out.metadata.checking_disabled = request.metadata.checking_disabled;
    let dnssec = request.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok);
    let mut ede = None;
    match result {
        Ok(Hit { answer, stale_ttl }) => {
            if !answer.live() {
                return None;
            }
            let msg = &answer.message;
            out.metadata.response_code = msg.metadata.response_code;
            out.metadata.authentic_data =
                answer.secure && stale_ttl.is_none() && (dnssec || request.metadata.authentic_data);
            let age = u32::try_from(answer.received.elapsed().as_secs()).unwrap_or(u32::MAX);
            let select = |record: &Record| {
                let kind = record.record_type();
                if !dnssec
                    && kind != q.query_type()
                    && matches!(
                        kind,
                        RecordType::RRSIG
                            | RecordType::NSEC
                            | RecordType::NSEC3
                            | RecordType::DS
                            | RecordType::DNSKEY
                    )
                {
                    return None;
                }
                let mut record = record.clone();
                record.ttl =
                    stale_ttl.unwrap_or_else(|| record.ttl.min(answer.ttl).saturating_sub(age));
                Some(record)
            };
            out.answers.extend(msg.answers.iter().filter_map(select));
            out.authorities
                .extend(msg.authorities.iter().filter_map(select));
            if stale_ttl.is_some() {
                let code = if msg.metadata.response_code == ResponseCode::NXDomain {
                    19
                } else {
                    3
                };
                ede = Some((
                    code,
                    format!(
                        "{} {} IN",
                        q.name().to_ascii().trim_end_matches('.'),
                        q.query_type()
                    ),
                ));
            }
        }
        Err(reason) => {
            out.metadata.response_code = ResponseCode::ServFail;
            ede = match reason {
                Failure::Deadline => {
                    Some((0, "Waiting for resolver. Please try again.".to_string()))
                }
                Failure::Bogus => Some((6, String::new())),
                _ => None,
            };
        }
    }
    if request.edns.is_some() {
        let mut opt = Edns::new();
        opt.set_max_payload(1232).set_dnssec_ok(dnssec);
        if let Some((code, text)) = ede {
            let mut raw = Vec::from(u16::to_be_bytes(code));
            raw.extend_from_slice(text.as_bytes());
            opt.options_mut().insert(EdnsOption::Unknown(15, raw));
        }
        out.set_edns(opt);
    }
    Datagram::decode(&out.to_vec().ok()?).ok()
}
