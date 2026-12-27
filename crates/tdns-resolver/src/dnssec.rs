//! Bounded UDP forwarding boundary for the S05 DNSSEC validator.
//!
//! This uses Hickory's signature and delegation verifier without its
//! resolver cache. Checked A and classified bogus results have a bounded
//! project-owned warm cache; daemon route admission remains separate.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hickory_net::NetError;
use hickory_net::dnssec::DnssecDnsHandle;
use hickory_net::runtime::TokioRuntimeProvider;
use hickory_net::xfer::{DnsHandle, DnsResponseStream, FirstAnswer};
use hickory_proto::dnssec::{
    Proof, TrustAnchors,
    rdata::{DNSKEY, DS, RRSIG},
};
use hickory_proto::op::{
    DnsRequest, DnsRequestOptions, DnsResponse, Edns, Message, Query, ResponseCode,
};
use hickory_proto::rr::{DNSClass, Name, RData, RecordType};
use tdns_cache::Namespace;
use tdns_transport::OutboundSources;
use tdns_wire::datagram::{Datagram, ValidatedDnssecStatus};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Mutex, OnceCell};
use tokio::time::{Instant, timeout_at};

use crate::validate_peer;

pub mod cache;
mod delegation;

use delegation::VerifiedDelegationCache;

const MAX_VALIDATION_QUERIES: usize = 64;
type SharedValidationQueries = Arc<Mutex<HashMap<Vec<u8>, Arc<OnceCell<DnsResponse>>>>>;

/// A checked positive A RRset. A bogus or indeterminate proof is never
/// exposed as an answer by this boundary.
#[derive(Clone, Debug)]
pub struct ValidatedA {
    pub addresses: Vec<Ipv4Addr>,
    pub proof: Proof,
    pub response: DnsResponse,
}

impl ValidatedA {
    /// Rebind the locally checked result to a client query.
    pub fn client_reply(
        &self,
        request: &Datagram,
        server_limit: u16,
    ) -> Result<Datagram, ValidationError> {
        self.client_reply_aged(request, server_limit, Duration::ZERO, true)
    }

    pub(crate) fn client_reply_aged(
        &self,
        request: &Datagram,
        server_limit: u16,
        elapsed: Duration,
        retain_peer_ede: bool,
    ) -> Result<Datagram, ValidationError> {
        let status = match self.proof {
            Proof::Secure => ValidatedDnssecStatus::Secure,
            Proof::Insecure => ValidatedDnssecStatus::Insecure,
            Proof::Bogus => return Err(ValidationError::Bogus),
            Proof::Indeterminate => return Err(ValidationError::Indeterminate),
        };
        let wire = self
            .response
            .to_vec()
            .map_err(|_| ValidationError::InvalidResponse)?;
        let mut reply = Datagram::decode(&wire).map_err(|_| ValidationError::InvalidResponse)?;
        reply.age_cached_records(elapsed);
        if !retain_peer_ede {
            reply.clear_response_ede();
        }
        reply
            .shape_validated_a_response(request, server_limit, status)
            .map_err(|_| ValidationError::InvalidResponse)?;
        Ok(reply)
    }

    pub(crate) fn cache_ttl(&self) -> Option<u32> {
        let record_ttl = self
            .response
            .answers
            .iter()
            .map(|record| record.ttl)
            .min()?;
        let ttl = if self.proof == Proof::Secure {
            let now =
                u32::try_from(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs()).ok()?;
            let signature_ttl = self
                .response
                .answers
                .iter()
                .filter(|record| record.proof == Proof::Secure)
                .filter_map(|record| record.try_borrow::<RRSIG>())
                .map(|record| {
                    record
                        .data()
                        .input()
                        .sig_expiration
                        .get()
                        .saturating_sub(now)
                })
                .min()?;
            record_ttl.min(signature_ttl)
        } else {
            record_ttl
        };
        (ttl > 0).then_some(ttl)
    }
}

#[derive(Debug)]
pub enum ValidationError {
    InvalidQuery,
    InvalidPeer,
    MissingRootTrustAnchor,
    InvalidResponse,
    Bogus,
    BogusAnswer {
        response: Box<DnsResponse>,
        reason: Option<BogusReason>,
    },
    Indeterminate,
    Network(NetError),
}

/// A locally established reason for a bogus signed answer. Absence of a
/// reason must not be turned into a guessed client diagnostic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BogusReason {
    Signature,
    MissingDnskey,
}

impl ValidationError {
    /// With no EDNS, the pinned server returns bare SERVFAIL for bogus proof
    /// unless the client set CD. A CD client receives the retained A answer
    /// with AD clear. EDNS failures use the separate classified boundary.
    pub fn no_edns_client_reply(&self, request: &Datagram, server_limit: u16) -> Option<Datagram> {
        if request.has_edns() {
            return None;
        }
        match self {
            Self::BogusAnswer { response, .. } if request.checking_disabled() => {
                let wire = response.to_vec().ok()?;
                let mut reply = Datagram::decode(&wire).ok()?;
                reply
                    .shape_checking_disabled_bogus_a_response(request, server_limit)
                    .ok()?;
                Some(reply)
            }
            Self::Bogus | Self::BogusAnswer { .. } if !request.checking_disabled() => {
                Some(request.reply(ResponseCode::ServFail, true, server_limit))
            }
            _ => None,
        }
    }

    /// Emit an EDNS bogus reply only when the signed failure has a locally
    /// established reason. The original peer's EDE is retained in order.
    pub fn edns_client_reply(&self, request: &Datagram, server_limit: u16) -> Option<Datagram> {
        if !request.has_edns() {
            return None;
        }
        let Self::BogusAnswer {
            response,
            reason: Some(reason),
        } = self
        else {
            return None;
        };
        let wire = response.to_vec().ok()?;
        let upstream = Datagram::decode(&wire).ok()?;
        let (code, text): (u16, String) = match reason {
            BogusReason::Signature => {
                let (name, _, _) = request.single_question()?;
                (
                    6,
                    format!(
                        "Attack detected! {} A IN",
                        name.to_ascii().trim_end_matches('.')
                    ),
                )
            }
            BogusReason::MissingDnskey => {
                let (name, _, _) = request.single_question()?;
                (
                    9,
                    format!(
                        "Attack detected! No SEP matching the DS found for {}",
                        name.to_ascii().trim_end_matches('.')
                    ),
                )
            }
        };
        let mut reply = if request.checking_disabled() {
            let mut answer = upstream.clone();
            answer
                .shape_checking_disabled_bogus_edns_a_response(request, server_limit)
                .ok()?;
            answer
        } else {
            let mut failure = request.dnssec_failure_reply(server_limit);
            for data in upstream.response_ede() {
                failure.append_response_ede(data).ok()?;
            }
            failure
        };
        let mut data = code.to_be_bytes().to_vec();
        data.extend_from_slice(text.as_bytes());
        reply.append_response_ede(&data).ok()?;
        Some(reply)
    }
}

#[derive(Clone)]
struct BoundUdpHandle {
    peer: SocketAddr,
    sources: OutboundSources,
    deadline: Instant,
    requests: Arc<AtomicUsize>,
    shared: SharedValidationQueries,
    delegation: Option<(Namespace, Arc<VerifiedDelegationCache>)>,
}

impl DnsHandle for BoundUdpHandle {
    type Response = DnsResponseStream;
    type Runtime = TokioRuntimeProvider;

    fn send(&self, request: DnsRequest) -> Self::Response {
        let this = self.clone();
        DnsResponseStream::from(Box::pin(async move { this.exchange(request).await }) as Pin<Box<_>>)
    }
}

impl BoundUdpHandle {
    async fn exchange(&self, request: DnsRequest) -> Result<DnsResponse, NetError> {
        if self.deadline <= Instant::now() {
            return Err(NetError::Timeout);
        }
        let (mut message, _) = request.into_parts();
        if message.queries.len() != 1 {
            return Err(NetError::from("DNSSEC peer request needs one question"));
        }
        // The validator checks the complete response locally. Ask the peer
        // for raw signatures and do not accept its AD assertion as proof.
        message.metadata.authentic_data = false;
        message.metadata.checking_disabled = true;
        message
            .edns
            .get_or_insert_with(Edns::new)
            .set_dnssec_ok(true)
            .set_max_payload(1232);
        let wire = message.to_vec()?;
        if let Some((namespace, cache)) = &self.delegation {
            let question = &message.queries[0];
            let kind = question.query_type();
            if matches!(kind, RecordType::DS | RecordType::DNSKEY)
                && let Some(response) = cache
                    .get(*namespace, question.name(), kind, &wire, self.deadline)
                    .await
            {
                return Ok(response);
            }
        }
        // DNS IDs differ between concurrent validation branches. Every other
        // wire byte must match before the branches may share peer work.
        let mut key = wire.clone();
        key[..2].fill(0);
        let cell = {
            let mut shared = timeout_at(self.deadline, self.shared.lock())
                .await
                .map_err(|_| NetError::Timeout)?;
            if let Some(cell) = shared.get(&key) {
                Arc::clone(cell)
            } else {
                if shared.len() >= MAX_VALIDATION_QUERIES {
                    return Err(NetError::Busy);
                }
                let cell = Arc::new(OnceCell::new());
                shared.insert(key, Arc::clone(&cell));
                cell
            }
        };
        let response = timeout_at(
            self.deadline,
            cell.get_or_try_init(|| self.exchange_once(&wire)),
        )
        .await
        .map_err(|_| NetError::Timeout)??;
        let mut rebound = response.as_buffer().to_vec();
        rebound[..2].copy_from_slice(&wire[..2]);
        DnsResponse::from_buffer(rebound).map_err(NetError::from)
    }

    async fn exchange_once(&self, wire: &[u8]) -> Result<DnsResponse, NetError> {
        if self
            .requests
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                (count < MAX_VALIDATION_QUERIES).then_some(count + 1)
            })
            .is_err()
        {
            return Err(NetError::Busy);
        }
        let query =
            Datagram::decode(wire).map_err(|_| NetError::from("invalid DNSSEC peer query"))?;
        let socket = timeout_at(
            self.deadline,
            self.sources.connect_udp(self.peer, self.deadline),
        )
        .await
        .map_err(|_| NetError::Timeout)??;
        timeout_at(self.deadline, socket.send(wire))
            .await
            .map_err(|_| NetError::Timeout)??;
        let mut buffer = vec![0; u16::MAX as usize];
        loop {
            let size = timeout_at(self.deadline, socket.recv(&mut buffer))
                .await
                .map_err(|_| NetError::Timeout)??;
            if size < 2 || u16::from_be_bytes([buffer[0], buffer[1]]) != query.id() {
                continue;
            }
            let truncated_header = size >= 12 && buffer[2] & 0x82 == 0x82 && buffer[2] & 0x78 == 0;
            let response = match Datagram::decode(&buffer[..size]) {
                Ok(response) => response,
                Err(_) if truncated_header => return self.exchange_tcp(wire, &query).await,
                Err(_) => return Err(NetError::from("invalid DNSSEC peer response")),
            };
            if !response.is_answer_to(&query) {
                continue;
            }
            if response.is_truncated() {
                return self.exchange_tcp(wire, &query).await;
            }
            let mut wire_response = buffer[..size].to_vec();
            wire_response[3] &= !0x20; // Upstream AD is not local proof.
            return DnsResponse::from_buffer(wire_response).map_err(NetError::from);
        }
    }

    async fn exchange_tcp(&self, wire: &[u8], query: &Datagram) -> Result<DnsResponse, NetError> {
        let mut stream = timeout_at(
            self.deadline,
            self.sources.connect_tcp(self.peer, self.deadline),
        )
        .await
        .map_err(|_| NetError::Timeout)??;
        let length =
            u16::try_from(wire.len()).map_err(|_| NetError::from("DNSSEC query too large"))?;
        timeout_at(self.deadline, stream.write_all(&length.to_be_bytes()))
            .await
            .map_err(|_| NetError::Timeout)??;
        timeout_at(self.deadline, stream.write_all(wire))
            .await
            .map_err(|_| NetError::Timeout)??;
        let mut prefix = [0; 2];
        timeout_at(self.deadline, stream.read_exact(&mut prefix))
            .await
            .map_err(|_| NetError::Timeout)??;
        let size = usize::from(u16::from_be_bytes(prefix));
        if size < 12 {
            return Err(NetError::from("invalid DNSSEC TCP response"));
        }
        let mut frame = vec![0; size];
        timeout_at(self.deadline, stream.read_exact(&mut frame))
            .await
            .map_err(|_| NetError::Timeout)??;
        let response =
            Datagram::decode(&frame).map_err(|_| NetError::from("invalid DNSSEC TCP response"))?;
        if !response.is_answer_to(query) || response.is_truncated() {
            return Err(NetError::from("uncorrelated DNSSEC TCP response"));
        }
        frame[3] &= !0x20;
        DnsResponse::from_buffer(frame).map_err(NetError::from)
    }
}

/// Validate one forwarding A answer against an explicit trust-anchor set.
/// The same absolute deadline bounds the answer and every DNSKEY/DS request.
/// This adapter uses UDP with TCP retry on truncation and no public ECS.
/// The separate daemon route does not use this validating forwarder yet.
pub async fn validate_forwarded_a(
    request: &Datagram,
    peer: SocketAddr,
    sources: OutboundSources,
    anchors: Arc<TrustAnchors>,
    deadline: Instant,
) -> Result<ValidatedA, ValidationError> {
    validate_forwarded_a_with_delegation(request, peer, sources, anchors, deadline, None).await
}

async fn validate_forwarded_a_with_delegation(
    request: &Datagram,
    peer: SocketAddr,
    sources: OutboundSources,
    anchors: Arc<TrustAnchors>,
    deadline: Instant,
    delegation: Option<(Namespace, Arc<VerifiedDelegationCache>)>,
) -> Result<ValidatedA, ValidationError> {
    let question_name = checked_question_name(request)?;
    validate_peer(peer).map_err(|_| ValidationError::InvalidPeer)?;
    // This first adapter validates a root-anchored chain. Hickory's
    // `is_empty` checks root keys, so a named-only set is not sufficient.
    if anchors.is_empty() {
        return Err(ValidationError::MissingRootTrustAnchor);
    }
    // Validation subqueries carry only the checked question. Client EDNS
    // options are not authority for the private DNSSEC peer exchange.
    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(question_name.clone(), RecordType::A));
    let mut options = DnsRequestOptions::default();
    options.edns_payload_len = 1232;
    let shared = Arc::new(Mutex::new(HashMap::new()));
    let handle = DnssecDnsHandle::with_trust_anchor(
        BoundUdpHandle {
            peer,
            sources,
            deadline,
            requests: Arc::new(AtomicUsize::new(0)),
            shared: Arc::clone(&shared),
            delegation: delegation.clone(),
        },
        anchors,
    );
    let response = timeout_at(
        deadline,
        handle
            .send(DnsRequest::new(message, options))
            .first_answer(),
    )
    .await
    .map_err(|_| ValidationError::Network(NetError::Timeout))?
    .map_err(ValidationError::Network)?;
    let outcome = match checked_a_response(response, question_name) {
        Err(ValidationError::BogusAnswer { response, .. }) => {
            let reason = if request.has_edns() {
                diagnose_bogus(&handle, &response, question_name, deadline).await
            } else {
                None
            };
            Err(ValidationError::BogusAnswer { response, reason })
        }
        result => result,
    };
    if let Some((namespace, cache)) = delegation {
        cache.collect(namespace, &handle, &shared, deadline).await;
    }
    outcome
}

fn checked_question_name(request: &Datagram) -> Result<&Name, ValidationError> {
    if !request.is_request()
        || !request.is_standard_query()
        || !request.recursion_desired()
        || request.is_signed()
        || !matches!(
            request.single_question(),
            Some((_, DNSClass::IN, RecordType::A))
        )
        || request
            .request_ecs()
            .map_err(|_| ValidationError::InvalidQuery)?
            .is_some()
    {
        return Err(ValidationError::InvalidQuery);
    }
    let (question_name, _, _) = request
        .single_question()
        .ok_or(ValidationError::InvalidQuery)?;
    Ok(question_name)
}

async fn validated_rrset(
    handle: &DnssecDnsHandle<BoundUdpHandle>,
    name: Name,
    record_type: RecordType,
    deadline: Instant,
) -> Option<DnsResponse> {
    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(name, record_type));
    let mut options = DnsRequestOptions::default();
    options.edns_payload_len = 1232;
    timeout_at(
        deadline,
        handle
            .send(DnsRequest::new(message, options))
            .first_answer(),
    )
    .await
    .ok()?
    .ok()
}

async fn diagnose_bogus(
    handle: &DnssecDnsHandle<BoundUdpHandle>,
    answer: &DnsResponse,
    question_name: &Name,
    deadline: Instant,
) -> Option<BogusReason> {
    let mut signers = answer
        .answers
        .iter()
        .filter_map(|record| record.try_borrow::<RRSIG>())
        .filter(|record| record.data().input().type_covered == RecordType::A)
        .map(|record| record.data().input().signer_name.clone());
    let signer = signers.next()?;
    if !signer.zone_of(question_name) || signers.any(|name| name != signer) {
        return None;
    }
    let keys = validated_rrset(handle, signer.clone(), RecordType::DNSKEY, deadline).await?;
    let dnskeys: Vec<_> = keys
        .answers
        .iter()
        .filter(|record| record.name == signer)
        .filter_map(|record| record.try_borrow::<DNSKEY>())
        .collect();
    if dnskeys.is_empty() {
        return None;
    }
    if dnskeys.iter().any(|record| record.proof().is_secure()) {
        return Some(BogusReason::Signature);
    }
    let ds = validated_rrset(handle, signer.clone(), RecordType::DS, deadline).await?;
    let secure_ds: Vec<_> = ds
        .answers
        .iter()
        .filter(|record| record.name == signer)
        .filter_map(|record| record.try_borrow::<DS>())
        .filter(|record| record.proof().is_secure())
        .collect();
    if secure_ds.is_empty() {
        return None;
    }
    let covered = secure_ds.iter().try_fold(false, |covered, ds| {
        dnskeys.iter().try_fold(covered, |covered, key| {
            ds.data()
                .covers(&signer, key.data())
                .ok()
                .map(|match_| covered || match_)
        })
    })?;
    (!covered).then_some(BogusReason::MissingDnskey)
}

fn checked_a_response(
    response: DnsResponse,
    question_name: &hickory_proto::rr::Name,
) -> Result<ValidatedA, ValidationError> {
    if response.metadata.response_code != ResponseCode::NoError
        || !response.authorities.is_empty()
        || !response.additionals.is_empty()
    {
        return Err(ValidationError::InvalidResponse);
    }
    let mut addresses = Vec::new();
    let mut proof = None;
    let mut signature_proofs = Vec::new();
    for record in &response.answers {
        if record.name != *question_name || record.dns_class != DNSClass::IN {
            return Err(ValidationError::InvalidResponse);
        }
        match record.data {
            RData::A(address) => {
                if proof.is_some_and(|seen| seen != record.proof) {
                    return Err(ValidationError::InvalidResponse);
                }
                proof = Some(record.proof);
                addresses.push(address.0);
            }
            _ => {
                if !record
                    .try_borrow::<RRSIG>()
                    .is_some_and(|signature| signature.data().input().type_covered == RecordType::A)
                {
                    return Err(ValidationError::InvalidResponse);
                }
                signature_proofs.push(record.proof);
            }
        }
    }
    let Some(proof) = proof else {
        return Err(ValidationError::InvalidResponse);
    };
    // Hickory marks only the RRSIG it selected as verified. Other returned
    // signatures can remain indeterminate even for a secure RRset.
    let has_secure_signature = signature_proofs.contains(&Proof::Secure);
    if has_secure_signature != (proof == Proof::Secure) {
        return Err(ValidationError::InvalidResponse);
    }
    match proof {
        Proof::Bogus => {
            return Err(ValidationError::BogusAnswer {
                response: Box::new(response),
                reason: None,
            });
        }
        Proof::Indeterminate => return Err(ValidationError::Indeterminate),
        Proof::Secure | Proof::Insecure => {}
    }
    Ok(ValidatedA {
        addresses,
        proof,
        response,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    use hickory_proto::dnssec::{
        Algorithm,
        rdata::{DNSSECRData, sig::SigInput},
    };
    use hickory_proto::op::MessageType;
    use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
    use hickory_proto::rr::{Name, Record, SerialNumber, rdata::A};
    use tokio::net::{TcpListener, UdpSocket};

    #[test]
    fn bogus_no_edns_reply_is_servfail_without_opt_or_answer() {
        let mut query = Message::query();
        query.metadata.id = 41;
        query.metadata.recursion_desired = true;
        query.add_query(Query::query(
            Name::from_ascii("lab.example.com.").unwrap(),
            RecordType::A,
        ));
        let no_edns = Datagram::decode(&query.to_vec().unwrap()).unwrap();
        let reply = ValidationError::Bogus
            .no_edns_client_reply(&no_edns, 1232)
            .unwrap();
        let message = Message::from_vec(&reply.encode_public().unwrap()).unwrap();
        assert!(reply.is_answer_to(&no_edns));
        assert_eq!(message.metadata.response_code, ResponseCode::ServFail);
        assert!(message.metadata.recursion_available);
        assert!(!message.metadata.authentic_data);
        assert!(message.answers.is_empty());
        assert!(message.edns.is_none());

        query.edns = Some(Edns::new());
        let with_edns = Datagram::decode(&query.to_vec().unwrap()).unwrap();
        assert!(
            ValidationError::Bogus
                .no_edns_client_reply(&with_edns, 1232)
                .is_none()
        );
        assert!(
            ValidationError::InvalidResponse
                .no_edns_client_reply(&no_edns, 1232)
                .is_none()
        );
    }

    #[test]
    fn bogus_no_edns_cd_returns_only_the_retained_a_answer() {
        let name = Name::from_ascii("lab.example.com.").unwrap();
        let mut query = Message::query();
        query.metadata.id = 42;
        query.metadata.recursion_desired = true;
        query.metadata.checking_disabled = true;
        query.add_query(Query::query(name.clone(), RecordType::A));
        let request = Datagram::decode(&query.to_vec().unwrap()).unwrap();

        let mut answer = Message::response(7, hickory_proto::op::OpCode::Query);
        answer.add_query(Query::query(name.clone(), RecordType::A));
        answer.add_answer(Record::from_rdata(
            name.clone(),
            60,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
        ));
        let mut checked = DnsResponse::from_buffer(answer.to_vec().unwrap()).unwrap();
        checked.answers[0].proof = Proof::Bogus;
        let error = checked_a_response(checked, &name).unwrap_err();
        assert!(matches!(error, ValidationError::BogusAnswer { .. }));
        let reply = error.no_edns_client_reply(&request, 1232).unwrap();
        let wire = Message::from_vec(&reply.encode_public().unwrap()).unwrap();
        assert!(reply.is_answer_to(&request));
        assert_eq!(wire.metadata.response_code, ResponseCode::NoError);
        assert!(wire.metadata.checking_disabled);
        assert!(!wire.metadata.authentic_data);
        assert!(wire.edns.is_none());
        assert_eq!(wire.answers.len(), 1);

        query.edns = Some(Edns::new());
        let with_edns = Datagram::decode(&query.to_vec().unwrap()).unwrap();
        assert!(error.no_edns_client_reply(&with_edns, 1232).is_none());
    }

    #[test]
    fn bogus_edns_reply_requires_a_reason_and_preserves_client_flags() {
        let name = Name::from_ascii("lab.example.com.").unwrap();
        let mut query = Message::query();
        query.metadata.id = 42;
        query.metadata.recursion_desired = true;
        query.add_query(Query::query(name.clone(), RecordType::A));
        query.edns = Some(Edns::new());
        query.edns.as_mut().unwrap().set_dnssec_ok(true);
        let request = Datagram::decode(&query.to_vec().unwrap()).unwrap();

        let mut answer = Message::response(7, hickory_proto::op::OpCode::Query);
        answer.add_query(Query::query(name.clone(), RecordType::A));
        answer.add_answer(Record::from_rdata(
            name,
            60,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
        ));
        let mut edns = Edns::new();
        edns.options_mut()
            .insert(EdnsOption::Unknown(15, vec![0, 0]));
        answer.edns = Some(edns);
        let response = DnsResponse::from_buffer(answer.to_vec().unwrap()).unwrap();
        let unknown = ValidationError::BogusAnswer {
            response: Box::new(response.clone()),
            reason: None,
        };
        assert!(unknown.edns_client_reply(&request, 1232).is_none());
        assert!(
            ValidationError::Bogus
                .edns_client_reply(&request, 1232)
                .is_none()
        );

        let diagnosed = ValidationError::BogusAnswer {
            response: Box::new(response),
            reason: Some(BogusReason::Signature),
        };
        let reply = diagnosed.edns_client_reply(&request, 1232).unwrap();
        let wire = Message::from_vec(&reply.encode_public().unwrap()).unwrap();
        assert!(reply.is_answer_to(&request));
        assert_eq!(wire.metadata.response_code, ResponseCode::ServFail);
        assert!(!wire.metadata.authentic_data);
        assert!(wire.answers.is_empty());
        assert!(wire.edns.as_ref().unwrap().flags().dnssec_ok);
        assert_eq!(reply.response_ede().count(), 2);

        query.metadata.checking_disabled = true;
        query.edns.as_mut().unwrap().set_dnssec_ok(false);
        let cd_request = Datagram::decode(&query.to_vec().unwrap()).unwrap();
        let cd_reply = diagnosed.edns_client_reply(&cd_request, 1232).unwrap();
        let cd_wire = Message::from_vec(&cd_reply.encode_public().unwrap()).unwrap();
        assert_eq!(cd_wire.metadata.response_code, ResponseCode::NoError);
        assert!(cd_wire.metadata.checking_disabled);
        assert!(!cd_wire.metadata.authentic_data);
        assert_eq!(cd_wire.answers.len(), 1);
        assert!(!cd_wire.edns.as_ref().unwrap().flags().dnssec_ok);
        assert_eq!(cd_reply.response_ede().count(), 2);
    }

    #[test]
    fn positive_a_rrset_requires_uniform_proof_and_noerror() {
        let name = Name::from_ascii("lab.example.com.").unwrap();
        let mut reply = Message::response(7, hickory_proto::op::OpCode::Query);
        reply.add_query(Query::query(name.clone(), RecordType::A));
        let expected = [Ipv4Addr::new(192, 0, 2, 42), Ipv4Addr::new(192, 0, 2, 43)];
        for address in expected {
            reply.add_answer(Record::from_rdata(name.clone(), 60, RData::A(A(address))));
        }
        let mut checked = DnsResponse::from_buffer(reply.to_vec().unwrap()).unwrap();
        for record in &mut checked.answers {
            record.proof = Proof::Insecure;
        }
        let result = checked_a_response(checked, &name).unwrap();
        assert_eq!(result.addresses, expected);
        assert_eq!(result.proof, Proof::Insecure);

        let mut mixed = DnsResponse::from_buffer(reply.to_vec().unwrap()).unwrap();
        mixed.answers[0].proof = Proof::Insecure;
        mixed.answers[1].proof = Proof::Bogus;
        assert!(matches!(
            checked_a_response(mixed, &name),
            Err(ValidationError::InvalidResponse)
        ));

        reply.metadata.response_code = ResponseCode::ServFail;
        let mut failed = DnsResponse::from_buffer(reply.to_vec().unwrap()).unwrap();
        for record in &mut failed.answers {
            record.proof = Proof::Insecure;
        }
        assert!(matches!(
            checked_a_response(failed, &name),
            Err(ValidationError::InvalidResponse)
        ));

        let mut extra = DnsResponse::from_buffer(reply.to_vec().unwrap()).unwrap();
        extra.metadata.response_code = ResponseCode::NoError;
        for record in &mut extra.answers {
            record.proof = Proof::Insecure;
        }
        extra.additionals.push(Record::from_rdata(
            Name::from_ascii("unrelated.example.com.").unwrap(),
            60,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 99))),
        ));
        assert!(matches!(
            checked_a_response(extra, &name),
            Err(ValidationError::InvalidResponse)
        ));
    }

    #[test]
    fn s05_val_sig_proof_001_selected_signature_and_contradictory_cd_answer() {
        let name = Name::from_ascii("lab.example.com.").unwrap();
        let mut reply = Message::response(7, hickory_proto::op::OpCode::Query);
        reply.add_query(Query::query(name.clone(), RecordType::A));
        reply.add_answer(Record::from_rdata(
            name.clone(),
            60,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
        ));
        reply.add_answer(Record::from_rdata(
            name.clone(),
            60,
            RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(
                SigInput {
                    type_covered: RecordType::A,
                    algorithm: Algorithm::ED25519,
                    num_labels: 3,
                    original_ttl: 60,
                    sig_expiration: SerialNumber::new(2),
                    sig_inception: SerialNumber::new(1),
                    key_tag: 0,
                    signer_name: name.clone(),
                },
                vec![1],
            ))),
        ));
        let second_signature = reply.answers[1].clone();
        reply.add_answer(second_signature);

        let mut secure = DnsResponse::from_buffer(reply.to_vec().unwrap()).unwrap();
        secure.answers[0].proof = Proof::Secure;
        secure.answers[1].proof = Proof::Secure;
        assert_eq!(secure.answers[2].proof, Proof::Indeterminate);
        let selected = checked_a_response(secure, &name).unwrap();
        assert_eq!(selected.proof, Proof::Secure);
        assert_eq!(
            selected.cache_ttl(),
            None,
            "expired signature must not be cached"
        );

        let mut checked = DnsResponse::from_buffer(reply.to_vec().unwrap()).unwrap();
        checked.answers[0].proof = Proof::Bogus;
        checked.answers[1].proof = Proof::Secure;
        let error = checked_a_response(checked, &name).unwrap_err();
        assert!(matches!(error, ValidationError::InvalidResponse));

        let mut query = Message::query();
        query.metadata.checking_disabled = true;
        query.add_query(Query::query(name, RecordType::A));
        let request = Datagram::decode(&query.to_vec().unwrap()).unwrap();
        assert!(error.no_edns_client_reply(&request, 1232).is_none());
    }

    #[test]
    fn secure_cache_ttl_stops_at_selected_signature_expiry() {
        let name = Name::from_ascii("lab.example.com.").unwrap();
        let now = u32::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )
        .unwrap();
        let mut reply = Message::response(7, hickory_proto::op::OpCode::Query);
        reply.add_query(Query::query(name.clone(), RecordType::A));
        reply.add_answer(Record::from_rdata(
            name.clone(),
            60,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
        ));
        reply.add_answer(Record::from_rdata(
            name.clone(),
            60,
            RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(
                SigInput {
                    type_covered: RecordType::A,
                    algorithm: Algorithm::ED25519,
                    num_labels: 3,
                    original_ttl: 60,
                    sig_expiration: SerialNumber::new(now + 20),
                    sig_inception: SerialNumber::new(now - 60),
                    key_tag: 0,
                    signer_name: name.clone(),
                },
                vec![1],
            ))),
        ));
        let mut response = DnsResponse::from_buffer(reply.to_vec().unwrap()).unwrap();
        for answer in &mut response.answers {
            answer.proof = Proof::Secure;
        }
        let checked = checked_a_response(response, &name).unwrap();
        assert!(matches!(checked.cache_ttl(), Some(1..=20)));
    }

    #[tokio::test]
    async fn validation_query_does_not_forward_client_edns_options() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_address = peer.local_addr().unwrap();
        let mut client = Message::query();
        client.metadata.recursion_desired = true;
        client.add_query(Query::query(
            Name::from_ascii("lab.example.com.").unwrap(),
            RecordType::A,
        ));
        client
            .edns
            .get_or_insert_with(Edns::new)
            .options_mut()
            .insert(EdnsOption::Unknown(65_001, vec![1, 2, 3]));
        let request = Datagram::decode(&client.to_vec().unwrap()).unwrap();
        let task = tokio::spawn(async move {
            validate_forwarded_a(
                &request,
                peer_address,
                OutboundSources::default(),
                Arc::new(TrustAnchors::default()),
                Instant::now() + Duration::from_secs(1),
            )
            .await
        });
        let mut buffer = [0; 4096];
        let (size, _) = timeout_at(
            Instant::now() + Duration::from_secs(1),
            peer.recv_from(&mut buffer),
        )
        .await
        .unwrap()
        .unwrap();
        let upstream = Message::from_vec(&buffer[..size]).unwrap();
        assert!(upstream.metadata.recursion_desired);
        assert!(upstream.metadata.checking_disabled);
        assert!(upstream.edns.as_ref().unwrap().flags().dnssec_ok);
        assert!(
            upstream
                .edns
                .as_ref()
                .unwrap()
                .options()
                .get(EdnsCode::Unknown(65_001))
                .is_none()
        );
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }

    #[tokio::test]
    async fn missing_root_anchor_fails_before_peer_contact() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut client = Message::query();
        client.metadata.recursion_desired = true;
        client.add_query(Query::query(
            Name::from_ascii("lab.example.com.").unwrap(),
            RecordType::A,
        ));
        let request = Datagram::decode(&client.to_vec().unwrap()).unwrap();
        let result = validate_forwarded_a(
            &request,
            peer.local_addr().unwrap(),
            OutboundSources::default(),
            Arc::new(TrustAnchors::empty()),
            Instant::now() + Duration::from_secs(1),
        )
        .await;
        assert!(matches!(
            result,
            Err(ValidationError::MissingRootTrustAnchor)
        ));
        let mut buffer = [0; 512];
        assert!(
            timeout_at(
                Instant::now() + Duration::from_millis(50),
                peer.recv_from(&mut buffer)
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn validation_peer_flags_and_untrusted_ad_are_bounded_by_the_adapter() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let handle = BoundUdpHandle {
            peer: peer.local_addr().unwrap(),
            sources: OutboundSources::default(),
            deadline: Instant::now() + Duration::from_secs(1),
            requests: Arc::new(AtomicUsize::new(0)),
            shared: Arc::new(Mutex::new(HashMap::new())),
            delegation: None,
        };
        let mut question = Message::query();
        question.metadata.recursion_desired = true;
        question.add_query(Query::query(
            Name::from_ascii("lab.example.com.").unwrap(),
            RecordType::A,
        ));
        let mut lookup = tokio::spawn(async move {
            handle
                .exchange(DnsRequest::new(question, DnsRequestOptions::default()))
                .await
        });
        let mut buffer = [0; 4096];
        let (size, source) = timeout_at(
            Instant::now() + Duration::from_secs(1),
            peer.recv_from(&mut buffer),
        )
        .await
        .unwrap()
        .unwrap();
        let upstream = Message::from_vec(&buffer[..size]).unwrap();
        assert!(upstream.metadata.recursion_desired);
        assert!(upstream.metadata.checking_disabled);
        assert!(!upstream.metadata.authentic_data);
        assert!(upstream.edns.as_ref().unwrap().flags().dnssec_ok);

        let mut reply = Message::new(
            upstream.metadata.id,
            MessageType::Response,
            upstream.metadata.op_code,
        );
        reply.queries.clone_from(&upstream.queries);
        reply.metadata.authentic_data = true;
        reply.add_answer(Record::from_rdata(
            upstream.queries[0].name.clone(),
            60,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 42))),
        ));
        let mut stale = reply.clone();
        stale.metadata.id = stale.metadata.id.wrapping_add(1);
        peer.send_to(&stale.to_vec().unwrap(), source)
            .await
            .unwrap();
        assert!(
            timeout_at(Instant::now() + Duration::from_millis(50), &mut lookup)
                .await
                .is_err()
        );
        peer.send_to(&reply.to_vec().unwrap(), source)
            .await
            .unwrap();
        let response = lookup.await.unwrap().unwrap();
        assert!(!response.metadata.authentic_data);
        assert_eq!(response.answers[0].proof, Proof::Indeterminate);
    }

    #[tokio::test]
    async fn s05_val_sig_proof_001_duplicate_validation_questions_share_one_peer_reply() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let handle = BoundUdpHandle {
            peer: peer.local_addr().unwrap(),
            sources: OutboundSources::default(),
            deadline: Instant::now() + Duration::from_secs(1),
            requests: Arc::clone(&requests),
            shared: Arc::new(Mutex::new(HashMap::new())),
            delegation: None,
        };
        let mut query = Message::query();
        query.metadata.id = 101;
        query.metadata.recursion_desired = true;
        query.add_query(Query::query(
            Name::from_ascii("lab.example.com.").unwrap(),
            RecordType::DNSKEY,
        ));
        let mut second_query = query.clone();
        second_query.metadata.id = 102;
        let first = tokio::spawn({
            let handle = handle.clone();
            async move {
                handle
                    .exchange(DnsRequest::new(query, DnsRequestOptions::default()))
                    .await
            }
        });
        let second = tokio::spawn(async move {
            handle
                .exchange(DnsRequest::new(second_query, DnsRequestOptions::default()))
                .await
        });

        let mut buffer = [0; 4096];
        let (size, source) = timeout_at(
            Instant::now() + Duration::from_secs(1),
            peer.recv_from(&mut buffer),
        )
        .await
        .unwrap()
        .unwrap();
        let upstream = Message::from_vec(&buffer[..size]).unwrap();
        assert!(matches!(upstream.metadata.id, 101 | 102));
        assert!(
            timeout_at(
                Instant::now() + Duration::from_millis(50),
                peer.recv_from(&mut buffer)
            )
            .await
            .is_err()
        );
        let mut reply = Message::new(
            upstream.metadata.id,
            MessageType::Response,
            upstream.metadata.op_code,
        );
        reply.queries.clone_from(&upstream.queries);
        peer.send_to(&reply.to_vec().unwrap(), source)
            .await
            .unwrap();
        let first = first.await.unwrap().unwrap();
        let second = second.await.unwrap().unwrap();
        assert_eq!((first.metadata.id, second.metadata.id), (101, 102));
        assert_eq!(requests.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn cancelled_validation_query_allows_a_waiting_duplicate_to_retry() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let handle = BoundUdpHandle {
            peer: peer.local_addr().unwrap(),
            sources: OutboundSources::default(),
            deadline: Instant::now() + Duration::from_secs(1),
            requests: Arc::clone(&requests),
            shared: Arc::new(Mutex::new(HashMap::new())),
            delegation: None,
        };
        let mut query = Message::query();
        query.metadata.id = 201;
        query.add_query(Query::query(
            Name::from_ascii("lab.example.com.").unwrap(),
            RecordType::DNSKEY,
        ));
        let mut retry = query.clone();
        retry.metadata.id = 202;
        let first = tokio::spawn({
            let handle = handle.clone();
            async move {
                handle
                    .exchange(DnsRequest::new(query, DnsRequestOptions::default()))
                    .await
            }
        });
        let mut buffer = [0; 4096];
        let (_, _) = timeout_at(
            Instant::now() + Duration::from_secs(1),
            peer.recv_from(&mut buffer),
        )
        .await
        .unwrap()
        .unwrap();
        let second = tokio::spawn(async move {
            handle
                .exchange(DnsRequest::new(retry, DnsRequestOptions::default()))
                .await
        });
        tokio::task::yield_now().await;
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());

        let (size, source) = timeout_at(
            Instant::now() + Duration::from_secs(1),
            peer.recv_from(&mut buffer),
        )
        .await
        .unwrap()
        .unwrap();
        let upstream = Message::from_vec(&buffer[..size]).unwrap();
        assert_eq!(upstream.metadata.id, 202);
        let mut reply = Message::new(
            upstream.metadata.id,
            MessageType::Response,
            upstream.metadata.op_code,
        );
        reply.queries.clone_from(&upstream.queries);
        peer.send_to(&reply.to_vec().unwrap(), source)
            .await
            .unwrap();
        assert_eq!(second.await.unwrap().unwrap().metadata.id, 202);
        assert_eq!(requests.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn truncated_validation_reply_retries_the_same_query_over_tcp() {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tcp = TcpListener::bind(udp.local_addr().unwrap()).await.unwrap();
        let handle = BoundUdpHandle {
            peer: udp.local_addr().unwrap(),
            sources: OutboundSources::default(),
            deadline: Instant::now() + Duration::from_secs(2),
            requests: Arc::new(AtomicUsize::new(0)),
            shared: Arc::new(Mutex::new(HashMap::new())),
            delegation: None,
        };
        let mut question = Message::query();
        question.metadata.recursion_desired = true;
        question.add_query(Query::query(
            Name::from_ascii("lab.example.com.").unwrap(),
            RecordType::A,
        ));
        let lookup = tokio::spawn(async move {
            handle
                .exchange(DnsRequest::new(question, DnsRequestOptions::default()))
                .await
        });
        let mut buffer = [0; 4096];
        let (size, source) = timeout_at(
            Instant::now() + Duration::from_secs(2),
            udp.recv_from(&mut buffer),
        )
        .await
        .unwrap()
        .unwrap();
        let upstream = Message::from_vec(&buffer[..size]).unwrap();
        let mut reply = Message::response(upstream.metadata.id, upstream.metadata.op_code);
        reply.queries.clone_from(&upstream.queries);
        reply.metadata.authentic_data = true;
        reply.add_answer(Record::from_rdata(
            upstream.queries[0].name.clone(),
            60,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 42))),
        ));
        let mut partial = reply.to_vec().unwrap();
        partial[2] |= 0x02;
        partial.truncate(12);
        udp.send_to(&partial, source).await.unwrap();

        let (mut stream, _) = timeout_at(Instant::now() + Duration::from_secs(2), tcp.accept())
            .await
            .unwrap()
            .unwrap();
        let mut prefix = [0; 2];
        stream.read_exact(&mut prefix).await.unwrap();
        let mut tcp_query = vec![0; usize::from(u16::from_be_bytes(prefix))];
        stream.read_exact(&mut tcp_query).await.unwrap();
        assert_eq!(&tcp_query, &buffer[..size]);
        let answer = reply.to_vec().unwrap();
        stream
            .write_all(&(answer.len() as u16).to_be_bytes())
            .await
            .unwrap();
        stream.write_all(&answer).await.unwrap();
        let response = lookup.await.unwrap().unwrap();
        assert!(!response.metadata.authentic_data);
        assert_eq!(response.answers[0].proof, Proof::Indeterminate);
    }
}
