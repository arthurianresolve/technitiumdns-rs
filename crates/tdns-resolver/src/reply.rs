use super::Key;
use hickory_resolver::proto::{
    dnssec::{
        Proof,
        rdata::{DNSSECRData, NSEC, RRSIG},
    },
    op::{Edns, Message, MessageType, OpCode, Query, ResponseCode},
    rr::{
        Name, Record, RecordType, SerialNumber,
        rdata::CNAME,
        rdata::opt::{ClientSubnet, EdnsCode, EdnsOption},
    },
};
use std::{
    mem::size_of,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tdns_cache::ecs_cache::UpstreamEcsScope;
use tdns_wire::datagram::Datagram;
use tdns_wire::ttl::remaining_ttl;
use tokio::time::Instant;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Failure {
    Busy,
    Deadline,
    Upstream,
    DohBody,
    PeerServFail(SocketAddr),
    PeerTimeout,
    Bogus,
}

pub(super) enum Diagnostic {
    Answer(u16),
    Denial {
        owner: Name,
        kind: RecordType,
        code: u16,
    },
}

pub(super) struct Answer {
    message: Message,
    pub ttl: u32,
    pub received: Instant,
    pub bytes: usize,
    secure: bool,
    negative: bool,
    pub stale_allowed: bool,
    pub diagnostic: Option<Diagnostic>,
    pub errors: Vec<EdnsOption>,
    pub validating: bool,
    pub signatures_requested: bool,
    pub ecs_scope: Option<UpstreamEcsScope>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SignatureUse {
    Fresh,
    Reuse,
}

impl SignatureUse {
    fn permits(
        self,
        current: SerialNumber,
        inception: SerialNumber,
        expiration: SerialNumber,
    ) -> bool {
        // RFC 4035 §5.3.1 includes the last second for fresh validation.
        // At that instant the remaining lifetime is zero, even for stale data.
        current >= inception
            && (current < expiration || (self == Self::Fresh && current == expiration))
    }
}

fn signature_time() -> Option<u32> {
    Some(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() as u32)
}

fn signature_limit<'a>(
    records: impl Iterator<Item = &'a Record>,
    usage: SignatureUse,
    validated_only: bool,
    now: u32,
) -> Option<u32> {
    let current = SerialNumber::new(now);
    let mut limit = u32::MAX;
    for record in records {
        if let Some(signature) = record.try_borrow::<RRSIG>() {
            if validated_only && record.proof != Proof::Secure {
                continue;
            }
            let fields = signature.data().input();
            if !usage.permits(current, fields.sig_inception, fields.sig_expiration) {
                return None;
            }
            limit = limit.min(fields.sig_expiration.get().wrapping_sub(now));
            if usage == SignatureUse::Fresh {
                limit = limit.min(fields.original_ttl);
            }
        }
    }
    Some(limit)
}

fn signature_render_limit<'a>(
    records: impl Iterator<Item = &'a Record> + Clone,
    age: Duration,
    validated_only: bool,
    now: u32,
) -> u32 {
    let expiry =
        signature_limit(records.clone(), SignatureUse::Fresh, validated_only, now).unwrap_or(0);
    let ttl = records
        .filter_map(|record| {
            if validated_only && record.proof != Proof::Secure {
                return None;
            }
            record.try_borrow::<RRSIG>().map(|signature| {
                remaining_ttl(record.ttl.min(signature.data().input().original_ttl), age)
            })
        })
        .min()
        .unwrap_or(u32::MAX);
    expiry.min(ttl)
}

fn has_signature(records: &[Record], owner: &Name, covered: RecordType) -> bool {
    records.iter().any(|record| {
        &record.name == owner
            && record
                .try_borrow::<RRSIG>()
                .is_some_and(|signature| signature.data().input().type_covered == covered)
    })
}

pub(super) fn signed_negative_proof(message: &Message) -> bool {
    let records = &message.authorities;
    let soa = records
        .iter()
        .find(|record| record.record_type() == RecordType::SOA);
    let mut denials = records
        .iter()
        .filter(|record| matches!(record.record_type(), RecordType::NSEC | RecordType::NSEC3))
        .peekable();
    soa.is_some_and(|record| has_signature(records, &record.name, RecordType::SOA))
        && denials.peek().is_some()
        && denials.all(|record| has_signature(records, &record.name, record.record_type()))
}

fn nsec_covers(owner: &Name, next: &Name, queried: &Name) -> bool {
    match owner.cmp(next) {
        std::cmp::Ordering::Less => owner < queried && queried < next,
        std::cmp::Ordering::Greater => owner < queried || queried < next,
        std::cmp::Ordering::Equal => owner != queried,
    }
}

// A secure RRset marking cannot turn a contradictory NSEC into a denial.
// Hickory validates the full signature and wildcard proof; this guard only
// rejects contradictions visible at the final response boundary.
pub(super) fn nsec_denial_contradicts(message: &Message, query: &Query) -> bool {
    message.answers.is_empty() && nsec_authorities_contradict(message, query)
}

fn nsec_authorities_contradict(message: &Message, query: &Query) -> bool {
    if message
        .authorities
        .iter()
        .any(|record| record.record_type() == RecordType::NSEC3)
    {
        return false;
    }
    if !message
        .authorities
        .iter()
        .any(|record| record.record_type() == RecordType::NSEC)
    {
        return false;
    }
    match message.metadata.response_code {
        ResponseCode::NoError => message
            .authorities
            .iter()
            .filter_map(|record| record.try_borrow::<NSEC>())
            .any(|record| {
                record.name() == query.name()
                    && (record.data().type_set().contains(query.query_type())
                        || record.data().type_set().contains(RecordType::CNAME))
            }),
        ResponseCode::NXDomain => {
            let mut covered = false;
            for record in message
                .authorities
                .iter()
                .filter_map(|record| record.try_borrow::<NSEC>())
            {
                if record.name() == query.name() {
                    return true;
                }
                covered |= nsec_covers(
                    record.name(),
                    record.data().next_domain_name(),
                    query.name(),
                );
            }
            !covered
        }
        _ => false,
    }
}

fn alias_chain_matches(message: &Message, query: &Query, terminal: &Query) -> bool {
    if terminal.query_type() != query.query_type()
        || terminal.query_class() != query.query_class()
        || terminal.name() == query.name()
    {
        return false;
    }
    let mut name = query.name().clone();
    let mut owners = Vec::new();
    for _ in 0..=message.answers.len() {
        if &name == terminal.name() {
            return message.answers.iter().all(|record| {
                owners.contains(&record.name)
                    && record.dns_class == query.query_class()
                    && (record.record_type() == RecordType::CNAME
                        || record.try_borrow::<RRSIG>().is_some_and(|signature| {
                            signature.data().input().type_covered == RecordType::CNAME
                        }))
            });
        }
        if owners.contains(&name) {
            return false;
        }
        let mut aliases = message.answers.iter().filter_map(|record| {
            (record.name == name && record.dns_class == query.query_class())
                .then(|| {
                    record
                        .try_borrow::<CNAME>()
                        .map(|alias| alias.data().0.clone())
                })
                .flatten()
        });
        let Some(next) = aliases.next() else {
            return false;
        };
        if aliases.next().is_some() {
            return false;
        }
        owners.push(name);
        name = next;
    }
    false
}

impl Answer {
    /// Convert a plain native answer to the narrower persistent wire format.
    /// Only unsigned A/AAAA answers and SOA-backed negative address answers qualify;
    /// caller DO/CD/ECS eligibility is checked before starting the owner, and
    /// validation, ECS, or signed response state is excluded here as well.
    pub(super) fn persistent_datagrams(
        &self,
        key: &super::Key,
    ) -> Option<(Datagram, Datagram, u32, u64)> {
        if self.validating
            || self.secure
            || key.unchecked
            || key.ecs.is_some()
            || key.client_source.is_some()
            || key.query.query_class() != hickory_resolver::proto::rr::DNSClass::IN
            || !matches!(key.query.query_type(), RecordType::A | RecordType::AAAA)
        {
            return None;
        }
        let query = persistent_query(key)?;
        let mut response_message = self.message.clone();
        response_message.metadata.id = 0;
        response_message.queries.clear();
        response_message.add_query(key.query.clone());
        let response = Datagram::decode(&response_message.to_vec().ok()?).ok()?;
        let ttl = response
            .cacheable_unsigned_address_ttl(&query)
            .or_else(|| response.cacheable_unsigned_negative_address_ttl(&query))?;
        Some((
            query,
            response,
            ttl.min(self.ttl),
            u64::try_from(self.received.elapsed().as_millis()).unwrap_or(u64::MAX),
        ))
    }

    pub fn storage_reservation(&self) -> usize {
        let records = self.message.answers.iter().chain(&self.message.authorities);
        let record_count = self.message.answers.len() + self.message.authorities.len();
        let owner_bytes = records.fold(0usize, |total, record| {
            total.saturating_add(record.name.len())
        });
        let query_names = self.message.queries.iter().fold(0usize, |total, query| {
            total.saturating_add(query.name().len())
        });
        size_of::<Self>()
            .saturating_add(record_count.saturating_mul(size_of::<Record>()))
            .saturating_add(owner_bytes)
            .saturating_add(
                self.message
                    .queries
                    .len()
                    .saturating_mul(size_of::<Query>()),
            )
            .saturating_add(query_names)
            .saturating_add(self.bytes)
    }

    pub fn new(key: &Key, message: Message, checked: bool) -> Result<Self, Failure> {
        Self::new_with_terminal(key, message, checked, None)
    }

    pub(super) fn new_with_terminal(
        key: &Key,
        mut message: Message,
        checked: bool,
        terminal_negative: Option<&Query>,
    ) -> Result<Self, Failure> {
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
        let terminal = terminal_negative.unwrap_or(&key.query);
        if terminal_negative.is_some() && !alias_chain_matches(&message, &key.query, terminal) {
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
        // Hickory marks the RRSIG used to prove an RRset Secure and leaves
        // other signatures unverified. A bad extra signature cannot make an
        // already authenticated RRset bogus (RFC 4035 section 5.3.2).
        if checked
            && records.clone().any(|r| {
                r.record_type() != RecordType::RRSIG
                    && matches!(r.proof, Proof::Bogus | Proof::Indeterminate)
            })
        {
            return Err(Failure::Bogus);
        }
        let all_secure = checked
            && records
                .clone()
                .filter(|r| r.record_type() != RecordType::RRSIG)
                .all(|r| r.proof == Proof::Secure);
        let negative = terminal_negative.is_some()
            || message.answers.is_empty()
            || message.metadata.response_code == ResponseCode::NXDomain;
        let signed_denial = all_secure && negative && signed_negative_proof(&message);
        if signed_denial && nsec_authorities_contradict(&message, terminal) {
            return Err(Failure::Bogus);
        }
        let signed_aliases = terminal_negative.is_none()
            || message
                .answers
                .iter()
                .filter(|record| record.record_type() == RecordType::CNAME)
                .all(|record| has_signature(&message.answers, &record.name, RecordType::CNAME));
        let secure = all_secure
            && if negative {
                signed_denial && signed_aliases
            } else {
                true
            };
        let signed = records
            .clone()
            .any(|r| r.record_type() == RecordType::RRSIG);
        let mut ttl = records
            .clone()
            .filter(|r| !secure || r.record_type() != RecordType::RRSIG || r.proof == Proof::Secure)
            .map(|r| r.ttl)
            .min()
            .unwrap_or(0);
        if negative {
            if let Some(soa) = message
                .authorities
                .iter()
                .find_map(|r| r.try_borrow::<hickory_resolver::proto::rr::rdata::SOA>())
            {
                if !soa.name().zone_of(terminal.name()) {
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
        if signed {
            let lifetime = signature_time()
                .and_then(|now| signature_limit(records, SignatureUse::Fresh, secure, now));
            ttl = ttl.min(if checked {
                lifetime.ok_or(Failure::Bogus)?
            } else {
                // Forward an unchecked raw answer to this client, but never
                // reuse it after any attached signature has expired.
                lifetime.unwrap_or(0)
            });
        }
        // Avoid caching a secure result without its proof lifetime.
        if secure && !signed {
            ttl = 0
        }
        // Only an authenticated address RRset with a covering signature is
        // eligible. A chain or a negative proof needs its own lifetime model.
        let signed_address = secure
            && signed
            && matches!(key.query.query_type(), RecordType::A | RecordType::AAAA)
            && message.authorities.is_empty()
            && message
                .answers
                .iter()
                .any(|r| r.record_type() == key.query.query_type())
            && message.answers.iter().all(|r| {
                &r.name == key.query.name()
                    && (r.record_type() == key.query.query_type()
                        || r.try_borrow::<RRSIG>().is_some_and(|sig| {
                            sig.data().input().type_covered == key.query.query_type()
                        }))
            });
        let bytes = message.to_vec().map_err(|_| Failure::Upstream)?.len();
        Ok(Self {
            message,
            ttl,
            received: Instant::now(),
            bytes,
            secure,
            negative,
            stale_allowed: signed_address || (!signed && !checked && !key.unchecked),
            diagnostic: None,
            errors: Vec::new(),
            validating: checked,
            signatures_requested: true,
            ecs_scope: None,
        })
    }

    pub fn live(&self) -> bool {
        signature_time().is_some_and(|now| self.signatures_permit(SignatureUse::Reuse, now))
    }

    fn signatures_permit(&self, usage: SignatureUse, now: u32) -> bool {
        signature_limit(
            self.message.answers.iter().chain(&self.message.authorities),
            usage,
            self.secure,
            now,
        )
        .is_some()
    }

    pub fn positive(&self) -> bool {
        !self.negative
            && self.message.metadata.response_code == ResponseCode::NoError
            && !self.message.answers.is_empty()
    }

    pub fn negative_with_soa(&self) -> bool {
        self.negative
            && self
                .message
                .authorities
                .iter()
                .any(|record| record.record_type() == RecordType::SOA)
    }
}

pub(super) fn persistent_query(key: &super::Key) -> Option<Datagram> {
    let mut message = Message::new(0, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(key.query.clone());
    Datagram::decode(&message.to_vec().ok()?).ok()
}

pub(super) struct Hit {
    pub answer: Arc<Answer>,
    pub stale_ttl: Option<u32>,
    pub cached: bool,
}

fn extended_error(code: u16, text: &str) -> EdnsOption {
    let mut raw = Vec::from(code.to_be_bytes());
    raw.extend_from_slice(text.as_bytes());
    EdnsOption::Unknown(15, raw)
}

// The set borrows the cached signatures. Only the outgoing record is shortened.
type EmittedLadders<'a> = std::collections::HashSet<(&'a Name, u16, &'a [u8])>;

fn condensed_mtl_signature<'a>(
    record: &'a Record,
    seen: &mut Option<EmittedLadders<'a>>,
) -> Option<RRSIG> {
    use hickory_resolver::proto::{
        dnssec::{Algorithm, mtl_signed_ladder},
        rr::RData,
    };

    let RData::DNSSEC(DNSSECRData::RRSIG(sig)) = &record.data else {
        return None;
    };
    let input = sig.input();
    if record.proof != Proof::Secure || input.algorithm != Algorithm::MTLMLDSA44 {
        return None;
    }
    let (path, ladder) = mtl_signed_ladder(sig.sig())?;
    if seen
        .get_or_insert_with(Default::default)
        .insert((&input.signer_name, input.key_tag, ladder))
    {
        return None;
    }
    Some(RRSIG::from_sig(input.clone(), path.to_vec()))
}

pub(super) fn render(
    request: &Message,
    result: Result<Hit, Failure>,
    ecs_query: bool,
) -> Option<Datagram> {
    let q = request.queries.first()?;
    let mut out = Message::response(request.metadata.id, request.metadata.op_code);
    out.add_query(q.clone());
    out.metadata.recursion_desired = request.metadata.recursion_desired;
    out.metadata.recursion_available = true;
    out.metadata.checking_disabled = request.metadata.checking_disabled;
    let dnssec = request.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok);
    let mut ede = None;
    let mut options = Vec::new();
    // RFC 3225 requires the response DO bit to echo the client's DO bit,
    // including for a nonvalidating iterative resolver.
    let reply_do = dnssec;
    let mut ecs_scope = ecs_query.then_some(UpstreamEcsScope::Absent);
    match result {
        Ok(Hit {
            answer,
            stale_ttl,
            cached,
        }) => {
            // Fresh unvalidated data remains inspectable. A fresh diagnostic
            // must also reach the SERVFAIL branch for a non-CD client.
            // Cached copies remain ineligible after signature expiry.
            let cold_exception = !cached
                && (answer.diagnostic.is_some()
                    || (!answer.secure
                        && (!answer.validating || request.metadata.checking_disabled)));
            // Use one serial-time snapshot for eligibility and all outgoing TTLs.
            let now = signature_time()?;
            let usage = if !cached && stale_ttl.is_none() && answer.secure {
                SignatureUse::Fresh
            } else {
                SignatureUse::Reuse
            };
            if !answer.signatures_permit(usage, now) && !cold_exception {
                return None;
            }
            if ecs_query {
                ecs_scope = Some(answer.ecs_scope.unwrap_or(UpstreamEcsScope::Absent));
            }
            let stale_ttl = if answer.secure
                && let Some(ttl) = stale_ttl
            {
                let remaining = signature_limit(
                    answer.message.answers.iter(),
                    SignatureUse::Reuse,
                    true,
                    now,
                )?;
                Some(ttl.min(remaining))
            } else {
                stale_ttl
            };
            if !cached || answer.diagnostic.is_some() {
                options.extend(answer.errors.iter().cloned());
            }
            if let Some(diagnostic) = &answer.diagnostic {
                let name = q.name().to_ascii();
                let name = name.trim_end_matches('.');
                let (code, text) = match diagnostic {
                    Diagnostic::Answer(9) => (
                        9,
                        format!("Attack detected! No SEP matching the DS found for {name}"),
                    ),
                    Diagnostic::Answer(code) => (
                        *code,
                        format!("Attack detected! {name} {} IN", q.query_type()),
                    ),
                    Diagnostic::Denial { owner, kind, code } => (
                        if request.metadata.checking_disabled {
                            6
                        } else {
                            *code
                        },
                        format!(
                            "Attack detected! {} {kind} IN",
                            owner.to_ascii().trim_end_matches('.')
                        ),
                    ),
                };
                ede = Some((code, text));
            }
            let msg = &answer.message;
            let age = answer.received.elapsed();
            let negative_ttl = if answer.negative {
                msg.authorities
                    .iter()
                    .find_map(|record| {
                        record
                            .try_borrow::<hickory_resolver::proto::rr::rdata::SOA>()
                            .map(|soa| record.ttl.min(soa.data().minimum))
                    })
                    .unwrap_or(0)
            } else {
                answer.ttl
            };
            let check_signatures = answer.validating && answer.diagnostic.is_none();
            let answer_signature_limit = if check_signatures {
                signature_render_limit(msg.answers.iter(), age, answer.secure, now)
            } else {
                u32::MAX
            };
            let authority_signature_limit = if check_signatures {
                signature_render_limit(msg.authorities.iter(), age, answer.secure, now)
            } else {
                u32::MAX
            };
            out.metadata.response_code = msg.metadata.response_code;
            out.metadata.authentic_data =
                answer.secure && (dnssec || request.metadata.authentic_data);
            let compact = answer.secure && reply_do && q.query_type() != RecordType::RRSIG;
            let mut ladders = None;
            let mut select = |record, in_answer: bool| {
                let record: &Record = record;
                let kind = record.record_type();
                if !reply_do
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
                let mut outgoing = record.clone();
                if compact && let Some(sig) = condensed_mtl_signature(record, &mut ladders) {
                    outgoing.data = DNSSECRData::RRSIG(sig).into();
                }
                // Cache admission uses the shortest lifetime, but a CNAME
                // keeps its own RRset TTL and a negative SOA uses RFC 2308's
                // SOA/MINIMUM limit. Checked data also ends at signature expiry.
                let ttl = if (answer.diagnostic.is_some() && request.metadata.checking_disabled)
                    || (answer.negative && in_answer)
                    || (!answer.validating && answer.positive() && kind != RecordType::RRSIG)
                {
                    record.ttl
                } else if answer.negative {
                    record.ttl.min(negative_ttl)
                } else {
                    record.ttl.min(answer.ttl)
                };
                let signature_limit = if in_answer {
                    answer_signature_limit
                } else {
                    authority_signature_limit
                };
                outgoing.ttl =
                    stale_ttl.unwrap_or_else(|| remaining_ttl(ttl, age).min(signature_limit));
                Some(outgoing)
            };
            if answer.diagnostic.is_some() && !request.metadata.checking_disabled {
                out.metadata.response_code = ResponseCode::ServFail;
            } else {
                out.answers
                    .extend(msg.answers.iter().filter_map(|record| select(record, true)));
                out.authorities.extend(
                    msg.authorities
                        .iter()
                        .filter_map(|record| select(record, false)),
                );
            }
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
                        if answer.secure {
                            RecordType::RRSIG
                        } else {
                            q.query_type()
                        }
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
                Failure::DohBody => {
                    let question = format!("{} {} IN", q.name().to_ascii(), q.query_type());
                    options.extend(
                        crate::doh_body_failure_ede(&question)
                            .map(|data| EdnsOption::Unknown(15, data)),
                    );
                    None
                }
                Failure::PeerServFail(peer) => {
                    let question = format!("{} {} IN", q.name().to_ascii(), q.query_type());
                    options.push(extended_error(
                        22,
                        &format!("{peer} returned RCODE=ServerFailure for {question}"),
                    ));
                    options.push(extended_error(13, &question));
                    None
                }
                Failure::PeerTimeout => {
                    let question = format!("{} {} IN", q.name().to_ascii(), q.query_type());
                    options.push(extended_error(
                        22,
                        &format!("Request timed out for {question}"),
                    ));
                    options.push(extended_error(13, &question));
                    None
                }
                _ => None,
            };
        }
    }
    if request.edns.is_some() {
        let mut opt = Edns::new();
        opt.set_max_payload(1232).set_dnssec_ok(reply_do);
        if let (Some(scope), Some(client)) = (
            ecs_scope,
            request
                .edns
                .as_ref()
                .and_then(|edns| edns.options().get_all(EdnsCode::Subnet).first().cloned()),
        ) && let EdnsOption::Subnet(client) = client
        {
            let scope = match scope {
                UpstreamEcsScope::Absent => 0,
                UpstreamEcsScope::Reported(scope) => scope,
            };
            opt.options_mut()
                .insert(EdnsOption::Subnet(ClientSubnet::new(
                    client.addr(),
                    client.source_prefix(),
                    scope,
                )));
        }
        for option in options {
            opt.options_mut().insert(option);
        }
        if let Some((code, text)) = ede {
            opt.options_mut().insert(extended_error(code, &text));
        }
        out.set_edns(opt);
    }
    Datagram::decode(&out.to_vec().ok()?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_resolver::proto::{
        dnssec::{
            Algorithm,
            rdata::{DNSSECRData, NSEC, sig::SigInput},
        },
        op::{OpCode, Query},
        rr::{
            Name, RData,
            rdata::{A, AAAA, CNAME, SOA},
        },
    };
    use std::{net::Ipv6Addr, time::Duration};

    #[test]
    fn s05_failure_001_nonvalidating_answer_does_not_imply_a_negative_trust_anchor() {
        let name = Name::from_ascii("signed.example.").unwrap();
        let query = Query::query(name.clone(), RecordType::A);
        let key = Key {
            route: 0,
            generation: 0,
            query: query.clone(),
            unchecked: false,
            need_signatures: true,
            ecs: None,
            client_source: None,
        };
        let mut message = Message::response(0, OpCode::Query);
        message.add_query(query);
        message.add_answer(Record::from_rdata(
            name,
            60,
            RData::A(A([192, 0, 2, 1].into())),
        ));
        let answer = Answer::new(&key, message.clone(), false).unwrap();
        assert!(!answer.validating);
        let mut request = Message::query();
        request.add_query(key.query.clone());
        let mut edns = Edns::new();
        edns.set_dnssec_ok(true);
        request.set_edns(edns);
        for cached in [false, true] {
            let reply = render(
                &request,
                Ok(Hit {
                    answer: Arc::new(Answer::new(&key, message.clone(), false).unwrap()),
                    stale_ttl: None,
                    cached,
                }),
                false,
            )
            .unwrap();
            let reply = Message::from_vec(&reply.encode_public().unwrap()).unwrap();
            let edns = reply.edns.unwrap();
            let options = edns.options().get_all(EdnsCode::Unknown(15));
            assert!(options.is_empty(), "cached={cached}");
        }
    }

    #[test]
    fn s05_validation_002_rejects_secure_marked_false_nsec_denials() {
        let apex = Name::from_ascii("lab.example.com.").unwrap();
        let absent = Name::from_ascii("absent.lab.example.com.").unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        for (name, rcode, next, advertised, valid) in [
            (
                &apex,
                ResponseCode::NoError,
                "ns.lab.example.com.",
                None,
                true,
            ),
            (
                &apex,
                ResponseCode::NoError,
                "ns.lab.example.com.",
                Some(RecordType::A),
                false,
            ),
            (
                &apex,
                ResponseCode::NoError,
                "ns.lab.example.com.",
                Some(RecordType::CNAME),
                false,
            ),
            (
                &absent,
                ResponseCode::NXDomain,
                "z.lab.example.com.",
                None,
                true,
            ),
            (
                &absent,
                ResponseCode::NXDomain,
                "a.lab.example.com.",
                None,
                false,
            ),
            (
                &apex,
                ResponseCode::NXDomain,
                "z.lab.example.com.",
                None,
                false,
            ),
        ] {
            let query = Query::query(name.clone(), RecordType::A);
            let key = Key {
                route: 0,
                generation: 0,
                query: query.clone(),
                unchecked: false,
                need_signatures: true,
                ecs: None,
                client_source: None,
            };
            let mut message = Message::response(0, OpCode::Query);
            message.metadata.response_code = rcode;
            message.add_query(query);
            let soa = SOA::new(apex.clone(), apex.clone(), 1, 60, 60, 60, 60);
            let types = [RecordType::NS, RecordType::SOA, RecordType::DNSKEY]
                .into_iter()
                .chain(advertised);
            let nsec = NSEC::new_cover_self(Name::from_ascii(next).unwrap(), types);
            for (kind, data) in [
                (RecordType::SOA, RData::SOA(soa)),
                (RecordType::NSEC, RData::DNSSEC(DNSSECRData::NSEC(nsec))),
            ] {
                let mut record = Record::from_rdata(apex.clone(), 60, data);
                record.proof = Proof::Secure;
                message.add_authority(record);
                let mut signature = Record::from_rdata(
                    apex.clone(),
                    60,
                    RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(
                        SigInput {
                            type_covered: kind,
                            algorithm: Algorithm::ED25519,
                            num_labels: apex.num_labels(),
                            original_ttl: 60,
                            sig_expiration: SerialNumber::new(now + 120),
                            sig_inception: SerialNumber::new(now - 30),
                            key_tag: 1,
                            signer_name: apex.clone(),
                        },
                        vec![1],
                    ))),
                );
                signature.proof = Proof::Secure;
                message.add_authority(signature);
            }
            if rcode == ResponseCode::NXDomain && name == &apex {
                // A covering interval cannot erase an exact owner proved by
                // another NSEC in the same secure-marked response.
                let owner = Name::from_ascii("z.lab.example.com.").unwrap();
                let next = Name::from_ascii("a.lab.example.com.").unwrap();
                let mut record = Record::from_rdata(
                    owner.clone(),
                    60,
                    RData::DNSSEC(DNSSECRData::NSEC(NSEC::new_cover_self(
                        next,
                        [RecordType::A],
                    ))),
                );
                record.proof = Proof::Secure;
                message.add_authority(record);
                let mut signature = Record::from_rdata(
                    owner.clone(),
                    60,
                    RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(
                        SigInput {
                            type_covered: RecordType::NSEC,
                            algorithm: Algorithm::ED25519,
                            num_labels: owner.num_labels(),
                            original_ttl: 60,
                            sig_expiration: SerialNumber::new(now + 120),
                            sig_inception: SerialNumber::new(now - 30),
                            key_tag: 1,
                            signer_name: apex.clone(),
                        },
                        vec![1],
                    ))),
                );
                signature.proof = Proof::Secure;
                message.add_authority(signature);
            }
            if rcode == ResponseCode::NoError && advertised == Some(RecordType::A) {
                let mut insecure = message.clone();
                for record in &mut insecure.authorities {
                    record.proof = Proof::Insecure;
                }
                assert!(!Answer::new(&key, insecure, true).unwrap().secure);
            }
            let result = Answer::new(&key, message, true);
            if valid {
                assert!(result.unwrap().secure, "{rcode} {next}");
            } else {
                assert!(matches!(result, Err(Failure::Bogus)), "{rcode} {next}");
            }
        }
    }

    #[test]
    fn cname_terminal_negative_uses_terminal_proof_and_negative_ttl() {
        // Secure marks isolate the response boundary; these placeholder
        // signatures are not a DNSSEC validation fixture.
        let alias = Name::from_ascii("alias.other.example.").unwrap();
        let terminal = Name::from_ascii("missing.lab.example.").unwrap();
        let zone = Name::from_ascii("lab.example.").unwrap();
        let query = Query::query(alias.clone(), RecordType::A);
        let terminal_query = Query::query(terminal.clone(), RecordType::A);
        let key = Key {
            route: 0,
            generation: 0,
            query: query.clone(),
            unchecked: false,
            need_signatures: true,
            ecs: None,
            client_source: None,
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        let signature = |owner: &Name, covered: RecordType| {
            let mut record = Record::from_rdata(
                owner.clone(),
                60,
                RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(
                    SigInput {
                        type_covered: covered,
                        algorithm: Algorithm::ED25519,
                        num_labels: owner.num_labels(),
                        original_ttl: 60,
                        sig_expiration: SerialNumber::new(now + 120),
                        sig_inception: SerialNumber::new(now - 30),
                        key_tag: 1,
                        signer_name: owner.clone(),
                    },
                    vec![1],
                ))),
            );
            record.proof = Proof::Secure;
            record
        };
        let build = |rcode: ResponseCode, next: &str, advertised: Option<RecordType>| {
            let mut message = Message::response(0, OpCode::Query);
            message.metadata.response_code = rcode;
            message.add_query(query.clone());
            let mut cname =
                Record::from_rdata(alias.clone(), 60, RData::CNAME(CNAME(terminal.clone())));
            cname.proof = Proof::Secure;
            message.add_answer(cname);
            message.add_answer(signature(&alias, RecordType::CNAME));
            let mut soa = Record::from_rdata(
                zone.clone(),
                60,
                RData::SOA(SOA::new(zone.clone(), zone.clone(), 1, 60, 60, 60, 15)),
            );
            soa.proof = Proof::Secure;
            message.add_authority(soa);
            message.add_authority(signature(&zone, RecordType::SOA));
            let owner = if rcode == ResponseCode::NXDomain {
                Name::from_ascii("a.lab.example.").unwrap()
            } else {
                terminal.clone()
            };
            let mut nsec = Record::from_rdata(
                owner.clone(),
                60,
                RData::DNSSEC(DNSSECRData::NSEC(NSEC::new_cover_self(
                    Name::from_ascii(next).unwrap(),
                    [RecordType::SOA].into_iter().chain(advertised),
                ))),
            );
            nsec.proof = Proof::Secure;
            message.add_authority(nsec);
            message.add_authority(signature(&owner, RecordType::NSEC));
            message
        };

        let nxdomain = build(ResponseCode::NXDomain, "z.lab.example.", None);
        let answer =
            Answer::new_with_terminal(&key, nxdomain, true, Some(&terminal_query)).unwrap();
        assert!(answer.secure);
        assert!(!answer.positive());
        assert_eq!(answer.ttl, 15);
        let mut request = Message::query();
        request.add_query(query.clone());
        let reply = render(
            &request,
            Ok(Hit {
                answer: Arc::new(answer),
                stale_ttl: None,
                cached: false,
            }),
            false,
        )
        .unwrap();
        let reply = Message::from_vec(&reply.encode_public().unwrap()).unwrap();
        assert_eq!(reply.answers[0].ttl, 60);
        assert_eq!(reply.authorities[0].ttl, 15);
        let mut capped = build(ResponseCode::NXDomain, "z.lab.example.", None);
        capped.answers[1].ttl = 20;
        let mut capped =
            Answer::new_with_terminal(&key, capped, true, Some(&terminal_query)).unwrap();
        assert_eq!(capped.ttl, 15);
        capped.received -= Duration::from_secs(5);
        let reply = render(
            &request,
            Ok(Hit {
                answer: Arc::new(capped),
                stale_ttl: None,
                cached: true,
            }),
            false,
        )
        .unwrap();
        let reply = Message::from_vec(&reply.encode_public().unwrap()).unwrap();
        assert_eq!(reply.answers[0].ttl, 15);
        assert_eq!(reply.authorities[0].ttl, 10);
        let false_interval = build(ResponseCode::NXDomain, "m.lab.example.", None);
        assert!(matches!(
            Answer::new_with_terminal(&key, false_interval, true, Some(&terminal_query)),
            Err(Failure::Bogus)
        ));

        let nodata = build(ResponseCode::NoError, "z.lab.example.", None);
        let answer = Answer::new_with_terminal(&key, nodata, true, Some(&terminal_query)).unwrap();
        assert!(answer.secure);
        assert!(!answer.positive());
        assert_eq!(answer.ttl, 15);
        let false_bitmap = build(ResponseCode::NoError, "z.lab.example.", Some(RecordType::A));
        assert!(matches!(
            Answer::new_with_terminal(&key, false_bitmap, true, Some(&terminal_query)),
            Err(Failure::Bogus)
        ));
    }

    #[test]
    fn nsec_interval_wrap_uses_canonical_name_order() {
        let apex = Name::from_ascii("lab.example.com.").unwrap();
        let last = Name::from_ascii("z.lab.example.com.").unwrap();
        let before = Name::from_ascii("a.lab.example.com.").unwrap();
        let after = Name::from_ascii("zz.lab.example.com.").unwrap();
        assert!(nsec_covers(&last, &apex, &after));
        assert!(!nsec_covers(&last, &apex, &before));
        assert!(!nsec_covers(&last, &apex, &last));
        assert!(!nsec_covers(&last, &apex, &apex));
    }

    #[test]
    fn hickory_name_order_matches_rfc4034_section_6_1() {
        // RFC 4034 §6.1 orders from the rightmost label, folds ASCII case,
        // and compares label octets without treating a shorter label as zero-padded.
        // Raw labels model the RFC's escaped octets. from_ascii deliberately
        // rejects those presentation forms, but NSEC names can arrive on wire.
        let names = [
            Name::from_ascii("example.").unwrap(),
            Name::from_ascii("a.example.").unwrap(),
            Name::from_ascii("yljkjljk.a.example.").unwrap(),
            Name::from_ascii("Z.a.example.").unwrap(),
            Name::from_ascii("zABC.a.EXAMPLE.").unwrap(),
            Name::from_ascii("z.example.").unwrap(),
            Name::from_labels([b"\x01".as_slice(), b"z", b"example"]).unwrap(),
            Name::from_ascii("*.z.example.").unwrap(),
            Name::from_labels([b"\x80".as_slice(), b"z", b"example"]).unwrap(),
        ];
        for pair in names.windows(2) {
            assert!(pair[0] < pair[1], "{} >= {}", pair[0], pair[1]);
        }
        assert_eq!(names[3], Name::from_ascii("z.a.EXAMPLE.").unwrap());
        assert!(names[1] < Name::from_labels([b"a\x00".as_slice(), b"example"]).unwrap());
        let inside = Name::from_ascii("za.a.example.").unwrap();
        assert!(nsec_covers(&names[3], &names[4], &inside));
        assert!(!nsec_covers(&names[3], &names[4], &names[3]));
        assert!(!nsec_covers(&names[3], &names[4], &names[4]));
        assert!(!nsec_covers(
            &names[3],
            &names[4],
            &Name::from_ascii("y.a.example.").unwrap()
        ));
    }

    #[test]
    fn s05_validation_002_only_fresh_signatures_include_the_expiration_second() {
        for (start, end) in [(100_u32, 200_u32), (u32::MAX - 5, 5)] {
            let permits = |usage: SignatureUse, now| {
                usage.permits(
                    SerialNumber::new(now),
                    SerialNumber::new(start),
                    SerialNumber::new(end),
                )
            };
            for usage in [SignatureUse::Fresh, SignatureUse::Reuse] {
                assert!(!permits(usage, start.wrapping_sub(1)));
                assert!(permits(usage, start));
                assert!(permits(usage, end.wrapping_sub(1)));
                assert!(!permits(usage, end.wrapping_add(1)));
                assert!(!permits(usage, start.wrapping_add(1 << 31)));
            }
            assert!(permits(SignatureUse::Fresh, end));
            assert!(!permits(SignatureUse::Reuse, end));
        }
    }

    #[test]
    fn signed_address_stale_eligibility_covers_a_and_aaaa() {
        let name = Name::from_ascii("address.example.").unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        for kind in [RecordType::A, RecordType::AAAA] {
            let query = hickory_resolver::proto::op::Query::query(name.clone(), kind);
            let key = Key {
                route: 0,
                generation: 0,
                query: query.clone(),
                unchecked: false,
                need_signatures: true,
                ecs: None,
                client_source: None,
            };
            let mut message = Message::response(0, OpCode::Query);
            message.add_query(query.clone());
            let data = match kind {
                RecordType::A => RData::A(A([192, 0, 2, 1].into())),
                RecordType::AAAA => RData::AAAA(AAAA(Ipv6Addr::LOCALHOST)),
                _ => unreachable!(),
            };
            let mut address = Record::from_rdata(name.clone(), 1, data);
            address.proof = Proof::Secure;
            message.add_answer(address);
            let mut signature = Record::from_rdata(
                name.clone(),
                1,
                RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(
                    SigInput {
                        type_covered: kind,
                        algorithm: Algorithm::ED25519,
                        num_labels: name.num_labels(),
                        original_ttl: 1,
                        sig_expiration: SerialNumber::new(now + 120),
                        sig_inception: SerialNumber::new(now - 30),
                        key_tag: 1,
                        signer_name: name.clone(),
                    },
                    vec![1],
                ))),
            );
            signature.proof = Proof::Secure;
            message.add_answer(signature);
            let mut answer = Answer::new(&key, message.clone(), true).unwrap();
            assert!(answer.stale_allowed, "{kind}");
            answer.received -= Duration::from_secs(2);
            let mut request = Message::query();
            request.add_query(query);
            request.set_edns(Edns::new());
            request.edns.as_mut().unwrap().set_dnssec_ok(true);
            let hit = Hit {
                answer: Arc::new(answer),
                stale_ttl: Some(30),
                cached: true,
            };
            let reply = render(&request, Ok(hit), false)
                .unwrap()
                .encode_public()
                .unwrap();
            let reply = Message::from_vec(&reply).unwrap();
            assert!(reply.metadata.authentic_data);
            assert_eq!(reply.answers.len(), 2);
            assert_eq!(reply.answers[0].record_type(), kind);
            assert_eq!(
                reply.answers[1]
                    .try_borrow::<RRSIG>()
                    .unwrap()
                    .data()
                    .input()
                    .type_covered,
                kind
            );
            assert!(reply.answers.iter().all(|record| record.ttl == 30));

            // Model a cached answer crossing the RRSIG boundary while its
            // stale TTL is still available. The response must lose AD by
            // refusing the expired generation altogether.
            let mut expired = Answer::new(&key, message, true).unwrap();
            let mut old_signature = Record::from_rdata(
                name.clone(),
                1,
                RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(
                    SigInput {
                        type_covered: kind,
                        algorithm: Algorithm::ED25519,
                        num_labels: name.num_labels(),
                        original_ttl: 1,
                        sig_expiration: SerialNumber::new(now - 1),
                        sig_inception: SerialNumber::new(now - 30),
                        key_tag: 1,
                        signer_name: name.clone(),
                    },
                    vec![1],
                ))),
            );
            old_signature.proof = Proof::Secure;
            expired.message.answers[1] = old_signature;
            assert!(!expired.live(), "{kind}");
            assert!(
                render(
                    &request,
                    Ok(Hit {
                        answer: Arc::new(expired),
                        stale_ttl: Some(30),
                        cached: true,
                    }),
                    false,
                )
                .is_none(),
                "{kind}"
            );
        }
    }

    #[test]
    fn s05_pq_dnssec_001_render_mtl_in_wire_order_from_complete_cached_proofs() {
        let mut full = Message::from_vec(include_bytes!(
            "../../../vendor/hickory-proto/src/dnssec/testdata/mtl_full.wire"
        ))
        .unwrap();
        let expected = Message::from_vec(include_bytes!(
            "../../../vendor/hickory-proto/src/dnssec/testdata/mtl_deduplicated.wire"
        ))
        .unwrap();
        for record in &mut full.answers {
            record.proof = Proof::Secure;
        }
        let query = full.queries[0].clone();
        let key = Key {
            route: 0,
            generation: 0,
            query: query.clone(),
            unchecked: false,
            need_signatures: true,
            ecs: None,
            client_source: None,
        };
        let answer = Arc::new(Answer::new(&key, full.clone(), true).unwrap());
        let mut request = Message::query();
        request.add_query(query);
        request.set_edns(Edns::new().set_dnssec_ok(true).clone());
        for cached in [false, true] {
            let reply = render(
                &request,
                Ok(Hit {
                    answer: answer.clone(),
                    stale_ttl: None,
                    cached,
                }),
                false,
            )
            .unwrap();
            let wire = reply.encode_public().unwrap();
            let decoded = Message::from_vec(&wire).unwrap();
            assert!(decoded.metadata.authentic_data);
            for (record, expected) in decoded.answers.iter().zip(&expected.answers) {
                assert_eq!(record.data, expected.data);
            }
            assert_eq!(decoded.answers.len(), expected.answers.len());
            assert_eq!(answer.message.answers, full.answers);
        }

        // A signature emitted first under a different signer/key or from an
        // unverified RRset cannot supply a ladder for the next secure signature.
        let second = full.answers.last().unwrap();
        let first = &full.answers[full.answers.len() - 2];
        for change in ["signer", "key", "proof", "ladder"] {
            let mut other = first.clone();
            let RData::DNSSEC(DNSSECRData::RRSIG(sig)) = &mut other.data else {
                unreachable!()
            };
            let mut input = sig.input().clone();
            let mut bytes = sig.sig().to_vec();
            match change {
                "signer" => input.signer_name = Name::root(),
                "key" => input.key_tag ^= 1,
                "proof" => other.proof = Proof::Indeterminate,
                _ => *bytes.last_mut().unwrap() ^= 1,
            }
            *sig = RRSIG::from_sig(input, bytes);
            let mut seen = None;
            assert!(condensed_mtl_signature(&other, &mut seen).is_none());
            assert!(
                condensed_mtl_signature(second, &mut seen).is_none(),
                "{change}"
            );
        }
    }

    #[test]
    fn s05_pq_dnssec_001_extra_unverified_signature_does_not_invalidate_secure_rrset() {
        let name = Name::from_ascii("dual.lab.example.com.").unwrap();
        let query = Query::query(name.clone(), RecordType::A);
        let key = Key {
            route: 0,
            generation: 0,
            query: query.clone(),
            unchecked: false,
            need_signatures: true,
            ecs: None,
            client_source: None,
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        let mut message = Message::response(0, OpCode::Query);
        message.add_query(query.clone());
        let mut address = Record::from_rdata(name.clone(), 60, RData::A(A([192, 0, 2, 1].into())));
        address.proof = Proof::Secure;
        message.add_answer(address);
        for (algorithm, proof, expiration) in [
            (Algorithm::ED25519, Proof::Secure, now + 120),
            (Algorithm::MLDSA44, Proof::Indeterminate, now - 1),
        ] {
            let mut signature = Record::from_rdata(
                name.clone(),
                60,
                RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(
                    SigInput {
                        type_covered: RecordType::A,
                        algorithm,
                        num_labels: name.num_labels(),
                        original_ttl: 60,
                        sig_expiration: SerialNumber::new(expiration),
                        sig_inception: SerialNumber::new(now - 60),
                        key_tag: 1,
                        signer_name: name.clone(),
                    },
                    vec![1],
                ))),
            );
            signature.proof = proof;
            message.add_answer(signature);
        }
        let mut bad_data = message.clone();
        bad_data.answers[0].proof = Proof::Bogus;
        assert!(matches!(
            Answer::new(&key, bad_data, true),
            Err(Failure::Bogus)
        ));
        let mut expired_proof = message.clone();
        let RData::DNSSEC(DNSSECRData::RRSIG(signature)) = &mut expired_proof.answers[1].data
        else {
            panic!("expected authenticated signature");
        };
        let mut input = signature.input().clone();
        input.sig_expiration = SerialNumber::new(now - 1);
        *signature = RRSIG::from_sig(input, signature.sig().to_vec());
        assert!(matches!(
            Answer::new(&key, expired_proof, true),
            Err(Failure::Bogus)
        ));
        let answer = Answer::new(&key, message, true).unwrap();
        assert!(answer.secure);
        assert!(answer.live());
        assert_eq!(answer.ttl, 60);
        let mut request = Message::query();
        request.add_query(query);
        let mut edns = Edns::new();
        edns.set_dnssec_ok(true);
        request.set_edns(edns);
        let reply = render(
            &request,
            Ok(Hit {
                answer: Arc::new(answer),
                stale_ttl: None,
                cached: false,
            }),
            false,
        )
        .unwrap();
        let reply = Message::from_vec(&reply.encode_public().unwrap()).unwrap();
        assert!(reply.metadata.authentic_data);
        assert_eq!(reply.answers.len(), 3);
        assert!(reply.answers.iter().all(|record| record.ttl > 0));
    }

    #[test]
    fn s05_validation_003_unchecked_signature_expiry_bounds_cache_but_allows_cold_cd() {
        let name = Name::from_ascii("expiry.lab.example.").unwrap();
        let query = Query::query(name.clone(), RecordType::A);
        let key = Key {
            route: 0,
            generation: 0,
            query: query.clone(),
            unchecked: true,
            need_signatures: true,
            ecs: None,
            client_source: None,
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        for (expiry, expired) in [(now + 30, false), (now - 1, true)] {
            let mut message = Message::response(0, OpCode::Query);
            message.add_query(query.clone());
            message.add_answer(Record::from_rdata(
                name.clone(),
                60,
                RData::A(A([192, 0, 2, 1].into())),
            ));
            message.add_answer(Record::from_rdata(
                name.clone(),
                60,
                RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(
                    SigInput {
                        type_covered: RecordType::A,
                        algorithm: Algorithm::ED25519,
                        num_labels: name.num_labels(),
                        original_ttl: 60,
                        sig_expiration: SerialNumber::new(expiry),
                        sig_inception: SerialNumber::new(now - 60),
                        key_tag: 1,
                        signer_name: name.clone(),
                    },
                    vec![1],
                ))),
            ));
            let mut answer = Answer::new(&key, message.clone(), false).unwrap();
            if expired {
                assert_eq!(answer.ttl, 0);
                assert!(!answer.live());
            } else {
                assert!((1..=30).contains(&answer.ttl));
                assert!(answer.live());
            }
            // The validating route's CD request still sees its fresh raw
            // response, even when that response cannot enter the cache.
            answer.validating = true;
            let mut request = Message::query();
            request.metadata.checking_disabled = true;
            request.add_query(query.clone());
            let mut edns = Edns::new();
            edns.set_dnssec_ok(true);
            request.set_edns(edns);
            if !expired {
                let mut cached = Answer::new(&key, message, false).unwrap();
                cached.message.answers[1] = Record::from_rdata(
                    name.clone(),
                    60,
                    RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(
                        SigInput {
                            type_covered: RecordType::A,
                            algorithm: Algorithm::ED25519,
                            num_labels: name.num_labels(),
                            original_ttl: 60,
                            sig_expiration: SerialNumber::new(now - 1),
                            sig_inception: SerialNumber::new(now - 60),
                            key_tag: 1,
                            signer_name: name.clone(),
                        },
                        vec![1],
                    ))),
                );
                // Its admission TTL is still positive, but the live check
                // must reject this cached generation after expiry.
                assert!(cached.ttl > 0);
                assert!(!cached.live());
                assert!(
                    render(
                        &request,
                        Ok(Hit {
                            answer: Arc::new(cached),
                            stale_ttl: None,
                            cached: true,
                        }),
                        false,
                    )
                    .is_none()
                );
            }
            let reply = render(
                &request,
                Ok(Hit {
                    answer: Arc::new(answer),
                    stale_ttl: None,
                    cached: false,
                }),
                false,
            )
            .expect("cold CD response must remain inspectable");
            let wire = Message::from_vec(&reply.encode_public().unwrap()).unwrap();
            assert!(!wire.metadata.authentic_data);
            assert_eq!(
                wire.answers
                    .iter()
                    .filter(|record| record.record_type() == RecordType::RRSIG)
                    .count(),
                1
            );
        }
    }

    #[test]
    fn alias_and_target_age_separately_and_cache_expires_at_the_first_boundary() {
        let alias = Name::from_ascii("alias.example.").unwrap();
        let target = Name::from_ascii("target.example.").unwrap();
        let query = Query::query(alias.clone(), RecordType::A);
        let mut request = Message::query();
        request.add_query(query.clone());
        let key = Key {
            route: 0,
            generation: 0,
            query,
            unchecked: false,
            need_signatures: true,
            ecs: None,
            client_source: None,
        };
        for (alias_ttl, target_ttl) in [(30, 60), (60, 30)] {
            let mut msg = Message::response(0, OpCode::Query);
            msg.add_answer(Record::from_rdata(
                alias.clone(),
                alias_ttl,
                RData::CNAME(CNAME(target.clone())),
            ));
            msg.add_answer(Record::from_rdata(
                target.clone(),
                target_ttl,
                RData::A(A([192, 0, 2, 1].into())),
            ));
            let mut answer = Answer::new(&key, msg, false).unwrap();
            assert_eq!(answer.ttl, 30);
            answer.received -= Duration::from_secs(5);
            let hit = Hit {
                answer: Arc::new(answer),
                stale_ttl: None,
                cached: true,
            };
            let bytes = render(&request, Ok(hit), false)
                .unwrap()
                .encode_public()
                .unwrap();
            let reply = Message::from_vec(&bytes).unwrap();
            assert!(!reply.metadata.recursion_desired);
            assert_eq!(reply.answers[0].ttl, alias_ttl - 5);
            assert_eq!(reply.answers[1].ttl, target_ttl - 5);
        }
    }

    #[test]
    fn alias_and_terminal_negative_advertise_independent_ttls() {
        let alias = Name::from_ascii("alias.other.example.").unwrap();
        let terminal = Name::from_ascii("missing.lab.example.").unwrap();
        let zone = Name::from_ascii("lab.example.").unwrap();
        let query = Query::query(alias.clone(), RecordType::A);
        let terminal_query = Query::query(terminal.clone(), RecordType::A);
        let mut request = Message::query();
        request.add_query(query.clone());
        let key = Key {
            route: 0,
            generation: 0,
            query: query.clone(),
            unchecked: false,
            need_signatures: true,
            ecs: None,
            client_source: None,
        };
        for rcode in [ResponseCode::NXDomain, ResponseCode::NoError] {
            for (alias_ttl, cache_ttl) in [(60, 45), (30, 30)] {
                let mut message = Message::response(0, OpCode::Query);
                message.metadata.response_code = rcode;
                message.add_query(query.clone());
                message.add_answer(Record::from_rdata(
                    alias.clone(),
                    alias_ttl,
                    RData::CNAME(CNAME(terminal.clone())),
                ));
                message.add_authority(Record::from_rdata(
                    zone.clone(),
                    60,
                    RData::SOA(SOA::new(zone.clone(), zone.clone(), 1, 60, 60, 60, 45)),
                ));
                let mut answer =
                    Answer::new_with_terminal(&key, message, false, Some(&terminal_query)).unwrap();
                assert_eq!(answer.ttl, cache_ttl);
                answer.received -= Duration::from_secs(5);
                let reply = render(
                    &request,
                    Ok(Hit {
                        answer: Arc::new(answer),
                        stale_ttl: None,
                        cached: true,
                    }),
                    false,
                )
                .unwrap();
                let reply = Message::from_vec(&reply.encode_public().unwrap()).unwrap();
                assert_eq!(reply.metadata.response_code, rcode);
                assert_eq!(reply.answers[0].ttl, alias_ttl - 5);
                assert_eq!(reply.authorities[0].ttl, 40);
            }
        }
    }

    #[test]
    fn cd_diagnostic_exposes_expired_signature_without_ad() {
        let name = Name::from_ascii("expired.example.").unwrap();
        let query = Query::query(name.clone(), RecordType::A);
        let key = Key {
            route: 0,
            generation: 0,
            query: query.clone(),
            unchecked: false,
            need_signatures: true,
            ecs: None,
            client_source: None,
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        let mut message = Message::response(0, OpCode::Query);
        message.add_query(query.clone());
        message.add_answer(Record::from_rdata(
            name.clone(),
            60,
            RData::A(A([192, 0, 2, 1].into())),
        ));
        message.add_answer(Record::from_rdata(
            name.clone(),
            60,
            RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(
                SigInput {
                    type_covered: RecordType::A,
                    algorithm: Algorithm::ED25519,
                    num_labels: name.num_labels(),
                    original_ttl: 60,
                    sig_expiration: SerialNumber::new(now - 1),
                    sig_inception: SerialNumber::new(now - 120),
                    key_tag: 1,
                    signer_name: name,
                },
                vec![1],
            ))),
        ));
        let mut answer = Answer::new(&key, message, false).unwrap();
        answer.diagnostic = Some(Diagnostic::Answer(6));
        answer.validating = true;
        assert!(!answer.live());
        let answer = Arc::new(answer);
        let mut request = Message::query();
        request.metadata.checking_disabled = true;
        request.add_query(query);
        request.set_edns(Edns::new());
        request.edns.as_mut().unwrap().set_dnssec_ok(true);
        let reply = render(
            &request,
            Ok(Hit {
                answer: answer.clone(),
                stale_ttl: None,
                cached: false,
            }),
            false,
        )
        .unwrap();
        let reply = Message::from_vec(&reply.encode_public().unwrap()).unwrap();
        assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
        assert!(!reply.metadata.authentic_data);
        assert_eq!(reply.answers.len(), 2);
        assert!(reply.answers.iter().all(|record| record.ttl == 60));

        request.metadata.checking_disabled = false;
        let failure = render(
            &request,
            Ok(Hit {
                answer,
                stale_ttl: None,
                cached: false,
            }),
            false,
        )
        .expect("non-CD diagnostic must return SERVFAIL");
        let failure = Message::from_vec(&failure.encode_public().unwrap()).unwrap();
        assert_eq!(failure.metadata.response_code, ResponseCode::ServFail);
        assert!(failure.answers.is_empty());
    }

    #[test]
    fn error_reply_preserves_recursion_desired() {
        for desired in [false, true] {
            let mut request = Message::query();
            request.metadata.recursion_desired = desired;
            request.add_query(Query::query(
                Name::from_ascii("example.").unwrap(),
                RecordType::A,
            ));
            let bytes = render(&request, Err(Failure::Upstream), false)
                .unwrap()
                .encode_public()
                .unwrap();
            let reply = Message::from_vec(&bytes).unwrap();
            assert_eq!(reply.metadata.recursion_desired, desired);
            assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
        }
    }

    #[test]
    fn native_ecs_error_reply_echoes_conservative_scope_zero() {
        let mut request = Message::query();
        request.add_query(Query::query(
            Name::from_ascii("ecs.example.").unwrap(),
            RecordType::A,
        ));
        let mut edns = Edns::new();
        edns.options_mut()
            .insert(EdnsOption::Subnet(ClientSubnet::new(
                "198.51.100.0".parse().unwrap(),
                24,
                0,
            )));
        request.set_edns(edns);
        let failure = render(&request, Err(Failure::Upstream), true).unwrap();
        let echoed = failure.ecs_option().unwrap().unwrap();
        assert_eq!(
            echoed.address,
            "198.51.100.0".parse::<std::net::IpAddr>().unwrap()
        );
        assert_eq!(echoed.source_prefix, 24);
        assert_eq!(echoed.scope_prefix, 0);
        assert!(
            render(&request, Err(Failure::Upstream), false)
                .unwrap()
                .ecs_option()
                .unwrap()
                .is_none()
        );
    }
}
