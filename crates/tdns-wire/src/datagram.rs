//! DNS packet framing and the boundary between private records and client replies.

use std::{fmt, net::IpAddr, time::Duration};

use hickory_proto::ProtoError;
use hickory_proto::op::{Edns, Header, Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::NULL;
use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsCode, EdnsOption};
use hickory_proto::rr::{Name, RData, Record};
use hickory_proto::serialize::binary::{
    BinDecodable, BinDecoder, BinEncodable, BinEncoder, DecodeError,
};
use ipnet::IpNet;

use crate::private_rdata::{PrivateRdata, PrivateRdataError};
use crate::ttl::remaining_ttl;

mod ecs_wire;
mod policy;

pub use hickory_proto::op::ResponseCode;
pub use hickory_proto::rr::{DNSClass, RecordType};
pub use policy::{BlockingMode, BlockingSoa};

const MAX_DNS_PAYLOAD: usize = u16::MAX as usize;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrivateType {
    Aname,
    Forwarder,
    Application,
}

impl PrivateType {
    pub fn from_code(code: u16) -> Option<Self> {
        match code {
            65_280 => Some(Self::Aname),
            65_281 => Some(Self::Forwarder),
            65_282 => Some(Self::Application),
            _ => None,
        }
    }

    pub const fn code(self) -> u16 {
        match self {
            Self::Aname => 65_280,
            Self::Forwarder => 65_281,
            Self::Application => 65_282,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WireError {
    Oversized,
    InvalidMessage,
    TrailingBytes,
    CannotEncode,
    SignedMessage,
    InvalidUdpLimit,
    InvalidEcs,
    DuplicateEcs,
    PrivateRecord(PrivateType),
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Oversized => f.write_str("DNS message exceeds the two-byte length limit"),
            Self::InvalidMessage => f.write_str("invalid DNS message"),
            Self::TrailingBytes => f.write_str("trailing bytes after DNS sections"),
            Self::CannotEncode => f.write_str("cannot encode DNS message"),
            Self::SignedMessage => f.write_str("signed DNS message requires its original encoding"),
            Self::InvalidUdpLimit => {
                f.write_str("DNS UDP payload limit must be at least 512 bytes")
            }
            Self::InvalidEcs => f.write_str("invalid EDNS client subnet option"),
            Self::DuplicateEcs => f.write_str("multiple EDNS client subnet options"),
            Self::PrivateRecord(kind) => write!(
                f,
                "record type {} belongs to internal DNS policy",
                kind.code()
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EcsOption {
    pub address: IpAddr,
    pub source_prefix: u8,
    pub scope_prefix: u8,
}

/// A locally verified DNSSEC result supplied by the resolver to the wire
/// formatter. Bogus and indeterminate results have no representation here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ValidatedDnssecStatus {
    Secure,
    Insecure,
}

impl std::error::Error for WireError {}

#[derive(Clone)]
pub struct Datagram(Message);

impl fmt::Debug for Datagram {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Datagram")
            .field("id", &self.0.metadata.id)
            .field("questions", &self.0.queries.len())
            .field("records", &self.records().count())
            .finish_non_exhaustive()
    }
}

impl Datagram {
    /// Decode exactly one DNS payload, without TCP framing.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        Self::decode_with_budget(bytes, MAX_POINTER_WORK)
    }

    fn decode_with_budget(bytes: &[u8], limit: usize) -> Result<Self, WireError> {
        if bytes.len() > MAX_DNS_PAYLOAD {
            return Err(WireError::Oversized);
        }
        let mut decoder = BinDecoder::new(bytes);
        let header = Header::read(&mut decoder).map_err(|_| WireError::InvalidMessage)?;
        #[cfg(test)]
        measure::note(|w| w.consumed += decoder.index());
        if !within_decode_budget(bytes, &header, limit) {
            return Err(WireError::InvalidMessage);
        }
        #[cfg(test)]
        let start = decoder.index();
        let sections = read_sections(&mut decoder, header);
        #[cfg(test)]
        measure::note(|w| w.consumed += decoder.index() - start);
        let message = sections.map_err(|_| WireError::InvalidMessage)?;
        if !decoder.is_empty() {
            return Err(WireError::TrailingBytes);
        }
        if message.edns.is_some() {
            ecs_wire::validate_ecs_lengths(bytes)?;
        }
        Ok(Self(message))
    }

    pub fn id(&self) -> u16 {
        self.0.metadata.id
    }

    /// Apply an HTTP Age value to DNS records before a DoH reply is returned
    /// or admitted to the resolver cache. OPT is not a resource record here.
    pub fn age_resource_records(&mut self, age_seconds: u64) {
        self.age_cached_records(Duration::from_secs(age_seconds));
    }

    /// Render each cached record with its own rounded remaining lifetime.
    /// The OPT pseudo-record carries flags and is excluded from TTL aging.
    pub fn age_cached_records(&mut self, elapsed: Duration) {
        for record in self
            .0
            .answers
            .iter_mut()
            .chain(self.0.authorities.iter_mut())
            .chain(self.0.additionals.iter_mut())
        {
            record.ttl = remaining_ttl(record.ttl, elapsed);
        }
    }

    pub fn is_request(&self) -> bool {
        self.0.metadata.message_type == MessageType::Query
    }

    pub fn is_standard_query(&self) -> bool {
        self.0.metadata.op_code == OpCode::Query
    }

    pub fn recursion_desired(&self) -> bool {
        self.0.metadata.recursion_desired
    }

    pub fn is_truncated(&self) -> bool {
        self.0.metadata.truncation
    }

    pub fn single_question(&self) -> Option<(&Name, DNSClass, RecordType)> {
        let [question] = self.0.queries.as_slice() else {
            return None;
        };
        Some((&question.name, question.query_class, question.query_type))
    }

    pub fn edns_version(&self) -> Option<u8> {
        self.0.edns.as_ref().map(Edns::version)
    }

    /// Read one structurally valid ECS option. The address must be the
    /// prefix-canonical address actually carried on wire.
    pub fn ecs_option(&self) -> Result<Option<EcsOption>, WireError> {
        let Some(edns) = self.0.edns.as_ref() else {
            return Ok(None);
        };
        let options = edns.options().get_all(EdnsCode::Subnet);
        let [EdnsOption::Subnet(subnet)] = options.as_slice() else {
            return if options.is_empty() {
                Ok(None)
            } else if options.len() > 1 {
                Err(WireError::DuplicateEcs)
            } else {
                Err(WireError::InvalidEcs)
            };
        };
        let address = subnet.addr();
        let source_prefix = subnet.source_prefix();
        let scope_prefix = subnet.scope_prefix();
        let family_bits = if address.is_ipv4() { 32 } else { 128 };
        if source_prefix > family_bits || scope_prefix > family_bits {
            return Err(WireError::InvalidEcs);
        }
        let network = IpNet::new(address, source_prefix).map_err(|_| WireError::InvalidEcs)?;
        if network.trunc().addr() != address {
            return Err(WireError::InvalidEcs);
        }
        Ok(Some(EcsOption {
            address,
            source_prefix,
            scope_prefix,
        }))
    }

    /// A client query must set ECS scope to zero.
    pub fn request_ecs(&self) -> Result<Option<EcsOption>, WireError> {
        if !self.is_request() {
            return Err(WireError::InvalidMessage);
        }
        let option = self.ecs_option()?;
        if option.is_some_and(|ecs| ecs.scope_prefix != 0) {
            return Err(WireError::InvalidEcs);
        }
        Ok(option)
    }

    /// Limit the ECS source sent to an upstream peer. The caller retains the
    /// original request for the client reply and cache lookup.
    pub fn with_ecs_source_cap(&self, max_source: u8) -> Result<Self, WireError> {
        let Some(client) = self.request_ecs()? else {
            return Ok(self.clone());
        };
        let family_bits = if client.address.is_ipv4() { 32 } else { 128 };
        if max_source > family_bits {
            return Err(WireError::InvalidEcs);
        }
        if client.source_prefix <= max_source {
            return Ok(self.clone());
        }
        let address = IpNet::new(client.address, max_source)
            .map_err(|_| WireError::InvalidEcs)?
            .trunc()
            .addr();
        let mut query = self.clone();
        let edns = query.0.edns.as_mut().ok_or(WireError::InvalidEcs)?;
        edns.options_mut().remove(EdnsCode::Subnet);
        edns.options_mut()
            .insert(EdnsOption::Subnet(ClientSubnet::new(
                address, max_source, 0,
            )));
        Ok(query)
    }

    /// Retry an ECS-refused upstream query without its client subnet. Keep
    /// the remaining EDNS options and the original client request separate.
    pub fn without_request_ecs(&self) -> Result<Self, WireError> {
        if self.request_ecs()?.is_none() {
            return Ok(self.clone());
        }
        let mut query = self.clone();
        query
            .0
            .edns
            .as_mut()
            .ok_or(WireError::InvalidEcs)?
            .options_mut()
            .remove(EdnsCode::Subnet);
        Ok(query)
    }

    /// Copy the client's public ECS source and address into a reply while
    /// setting only the scope supplied by validated upstream provenance.
    pub fn set_response_ecs(
        &mut self,
        request: &Self,
        scope: u8,
        server_limit: u16,
    ) -> Result<(), WireError> {
        if self.is_signed() || request.is_signed() {
            return Err(WireError::SignedMessage);
        }
        if !self.is_answer_to(request) {
            return Err(WireError::InvalidMessage);
        }
        if server_limit < 512 {
            return Err(WireError::InvalidUdpLimit);
        }
        let client = request.request_ecs()?.ok_or(WireError::InvalidEcs)?;
        let family_bits = if client.address.is_ipv4() { 32 } else { 128 };
        if scope > family_bits {
            return Err(WireError::InvalidEcs);
        }
        let edns = self
            .0
            .edns
            .get_or_insert_with(|| response_edns(server_limit));
        edns.set_max_payload(server_limit);
        edns.options_mut().remove(EdnsCode::Subnet);
        edns.options_mut()
            .insert(EdnsOption::Subnet(ClientSubnet::new(
                client.address,
                client.source_prefix,
                scope,
            )));
        Ok(())
    }

    pub fn is_signed(&self) -> bool {
        self.0.signature.is_some()
            || self
                .0
                .additionals
                .iter()
                .any(|record| matches!(record.record_type(), RecordType::TSIG | RecordType::SIG))
    }

    pub fn has_edns(&self) -> bool {
        self.0.edns.is_some()
    }

    /// Encode padding for an unsigned encrypted upstream query with EDNS.
    /// The block size covers the DNS message, excluding transport framing.
    pub fn encode_encrypted_query_with_padding(&self) -> Result<Option<Vec<u8>>, WireError> {
        const BLOCK: usize = 128;
        const OPTION_HEADER: usize = 4;

        if !self.is_request() {
            return Err(WireError::InvalidMessage);
        }
        if self.is_signed() {
            return Err(WireError::SignedMessage);
        }
        let Some(edns) = self.0.edns.as_ref() else {
            return Ok(None);
        };
        let limit = usize::from(edns.max_payload());
        let mut query = self.clone();
        query.strip_edns_padding();
        let bare = query.encode_internal()?;
        if bare.len().is_multiple_of(BLOCK) {
            return Ok(Some(bare));
        }
        let target = (bare.len() + OPTION_HEADER).next_multiple_of(BLOCK);
        if target > limit {
            return Ok(Some(bare));
        }
        query
            .0
            .edns
            .as_mut()
            .unwrap()
            .options_mut()
            .insert(EdnsOption::Unknown(
                12,
                vec![0; target - bare.len() - OPTION_HEADER],
            ));
        query.encode_internal().map(Some)
    }

    /// Discard hop-local EDNS padding and return its encoded size in bytes.
    pub fn strip_edns_padding(&mut self) -> usize {
        if self.is_signed() {
            return 0;
        }
        let mut removed = 0;
        if let Some(edns) = self.0.edns.as_mut() {
            edns.options_mut().options.retain(|(code, option)| {
                if let (EdnsCode::Padding, EdnsOption::Unknown(12, bytes)) = (code, option) {
                    removed += 4 + bytes.len();
                    false
                } else {
                    true
                }
            });
        }
        removed
    }

    pub fn checking_disabled(&self) -> bool {
        self.0.metadata.checking_disabled
    }

    pub fn is_answer_to(&self, request: &Self) -> bool {
        !self.is_request()
            && request.is_request()
            && self.id() == request.id()
            && self.0.metadata.op_code == request.0.metadata.op_code
            && self.0.queries == request.0.queries
    }

    pub fn reply(&self, status: ResponseCode, recursion_available: bool, udp_limit: u16) -> Self {
        let mut reply = Self::error_from_header(&self.0.metadata, status, recursion_available);
        reply.0.queries.clone_from(&self.0.queries);
        reply.0.edns = self.0.edns.as_ref().map(|_| response_edns(udp_limit));
        reply
    }

    /// Preserve the client's DO flag on a DNSSEC validation failure. General
    /// error replies use `reply` and do not claim DNSSEC processing.
    pub fn dnssec_failure_reply(&self, udp_limit: u16) -> Self {
        let mut reply = self.reply(ResponseCode::ServFail, true, udp_limit);
        if let (Some(request_edns), Some(response_edns)) = (&self.0.edns, reply.0.edns.as_mut()) {
            response_edns.set_dnssec_ok(request_edns.flags().dnssec_ok);
        }
        reply
    }

    /// Add a supplemental EDE diagnostic only when the client negotiated
    /// EDNS. The response builder never echoes client-supplied OPT options.
    pub fn reply_with_ede(
        &self,
        status: ResponseCode,
        recursion_available: bool,
        udp_limit: u16,
        code: u16,
        text: &str,
    ) -> Self {
        let mut reply = self.reply(status, recursion_available, udp_limit);
        if let Some(edns) = reply.0.edns.as_mut() {
            let mut data = Vec::with_capacity(2 + text.len());
            data.extend_from_slice(&code.to_be_bytes());
            data.extend_from_slice(text.as_bytes());
            edns.options_mut()
                .insert(EdnsOption::Unknown(policy::EDE_OPTION, data));
        }
        reply
    }

    /// Return the raw EDE payloads in wire order for a failed upstream reply.
    /// The caller can retain multiple diagnostics without decoding their text.
    pub fn response_ede(&self) -> impl Iterator<Item = &[u8]> {
        self.0
            .edns
            .iter()
            .flat_map(|edns| edns.options().as_ref().iter())
            .filter_map(|(code, option)| match (code, option) {
                (EdnsCode::Unknown(15), EdnsOption::Unknown(15, data)) if data.len() >= 2 => {
                    Some(data.as_slice())
                }
                _ => None,
            })
    }

    /// Omit malformed upstream EDE from a client reply. Keep the upstream
    /// response intact until cache admission has examined its options.
    pub fn discard_malformed_response_ede(&mut self) {
        if let Some(edns) = self.0.edns.as_mut() {
            edns.options_mut().options.retain(|(code, option)| {
                *code != EdnsCode::Unknown(policy::EDE_OPTION)
                    || !matches!(option, EdnsOption::Unknown(15, data) if data.len() < 2)
            });
        }
    }

    /// A warm validated answer retains its proof and records, but the
    /// upstream's cold diagnostic does not recur on a positive cache hit.
    pub fn clear_response_ede(&mut self) {
        if let Some(edns) = self.0.edns.as_mut() {
            edns.options_mut()
                .remove(EdnsCode::Unknown(policy::EDE_OPTION));
        }
    }

    /// Append a validated EDE payload to an EDNS client reply.
    pub fn append_response_ede(&mut self, data: &[u8]) -> Result<(), WireError> {
        if self.is_request() || data.len() < 2 || data.len() > u16::MAX as usize {
            return Err(WireError::InvalidMessage);
        }
        if let Some(edns) = self.0.edns.as_mut() {
            edns.options_mut()
                .insert(EdnsOption::Unknown(policy::EDE_OPTION, data.to_vec()));
        }
        Ok(())
    }

    /// Keep a failure reply encodable when many upstreams supplied large EDE
    /// payloads. Discard the diagnostic tail first; the caller places the
    /// latest peer's diagnostics at the front.
    pub fn fit_response_ede(&mut self) -> Result<(), WireError> {
        self.fit_response_ede_count().map(|_| ())
    }

    /// Fit a failure reply and return the number of EDE options omitted.
    pub fn fit_response_ede_count(&mut self) -> Result<usize, WireError> {
        let mut omitted = 0;
        loop {
            match self.encode_internal() {
                Ok(_) => return Ok(omitted),
                Err(WireError::Oversized | WireError::CannotEncode) => {}
                Err(error) => return Err(error),
            }
            let Some(edns) = self.0.edns.as_mut() else {
                return Err(WireError::Oversized);
            };
            let options = edns.options_mut().as_mut();
            let Some(index) = options
                .iter()
                .rposition(|(code, _)| *code == EdnsCode::Unknown(policy::EDE_OPTION))
            else {
                return Err(WireError::Oversized);
            };
            options.remove(index);
            omitted = omitted.saturating_add(1);
        }
    }

    /// Populate a reply without changing the question or negotiated EDNS metadata.
    pub fn with_zone_records(
        mut self,
        authoritative: bool,
        answers: Vec<Record>,
        authorities: Vec<Record>,
        additionals: Vec<Record>,
    ) -> Self {
        self.0.metadata.authoritative = authoritative;
        self.0.answers = answers;
        self.0.authorities = authorities;
        self.0.additionals = additionals;
        self
    }

    pub fn is_authoritative(&self) -> bool {
        self.0.metadata.authoritative
    }

    pub fn set_recursion_available(&mut self, value: bool) {
        self.0.metadata.recursion_available = value;
    }

    /// Match OPT presence to the client's EDNS negotiation before sending a reply.
    pub fn reconcile_edns(&mut self, request: &Self, server_limit: u16) {
        if request.0.edns.is_some() {
            self.0
                .edns
                .get_or_insert_with(|| response_edns(server_limit));
        } else {
            self.0.edns = None;
        }
    }

    pub fn response_code(&self) -> ResponseCode {
        self.0.metadata.response_code
    }

    /// Does this correlated unsigned reply assert a new result for the
    /// requested name? A bare referral or empty response is not a refresh.
    pub fn definitive_unsigned_refresh(&self, request: &Self) -> bool {
        if !self.is_answer_to(request) || self.is_signed() || self.is_truncated() {
            return false;
        }
        let Some((name, class, _)) = request.single_question() else {
            return false;
        };
        let has_answer = self
            .0
            .answers
            .iter()
            .any(|record| record.name == *name && record.dns_class == class);
        let has_soa = self.0.authorities.iter().any(|record| {
            record.dns_class == class
                && record.name.zone_of(name)
                && matches!(record.data, RData::SOA(_))
        });
        match self.response_code() {
            ResponseCode::NoError => has_answer || has_soa,
            ResponseCode::NXDomain => has_soa,
            _ => false,
        }
    }

    /// Convert a correlated unsigned upstream response into a recursive
    /// client response. Authentication remains clear until the local
    /// validator provides a separately verified result.
    pub fn shape_recursive_response(
        &mut self,
        request: &Self,
        server_limit: u16,
    ) -> Result<(), WireError> {
        if self.is_signed() || request.is_signed() {
            return Err(WireError::SignedMessage);
        }
        if !self.is_answer_to(request) {
            return Err(WireError::InvalidMessage);
        }
        if server_limit < 512 {
            return Err(WireError::InvalidUdpLimit);
        }
        self.0.metadata.authoritative = false;
        self.0.metadata.recursion_available = true;
        self.0.metadata.recursion_desired = request.0.metadata.recursion_desired;
        self.0.metadata.authentic_data = false;
        self.0.metadata.checking_disabled = request.0.metadata.checking_disabled;
        self.reconcile_edns(request, server_limit);
        if let Some(edns) = self.0.edns.as_mut() {
            edns.set_max_payload(server_limit);
        }
        Ok(())
    }

    /// Format a locally validated A reply for a client. The caller must
    /// supply status from a trusted validator, never from the upstream AD bit.
    /// A client without DO receives only the A RRset. EDE requires EDNS.
    pub fn shape_validated_a_response(
        &mut self,
        request: &Self,
        server_limit: u16,
        status: ValidatedDnssecStatus,
    ) -> Result<(), WireError> {
        self.check_positive_a_answer(request)?;
        let client_do = request
            .0
            .edns
            .as_ref()
            .is_some_and(|edns| edns.flags().dnssec_ok);
        let diagnostics: Vec<_> = self.response_ede().map(<[u8]>::to_vec).collect();
        self.0.metadata.id = request.id();
        self.shape_recursive_response(request, server_limit)?;
        self.0.metadata.authentic_data = status == ValidatedDnssecStatus::Secure;
        if !client_do {
            self.0
                .answers
                .retain(|record| record.record_type() == RecordType::A);
        }
        if request.0.edns.is_some() {
            let mut edns = response_edns(server_limit);
            edns.set_dnssec_ok(client_do);
            self.0.edns = Some(edns);
            for data in diagnostics {
                self.append_response_ede(&data)?;
            }
        }
        self.check_public()
    }

    /// Return a structurally checked bogus A answer only to a no-EDNS client
    /// that explicitly set CD. Authentication remains clear and RRSIG is
    /// removed because the client did not request DNSSEC records.
    pub fn shape_checking_disabled_bogus_a_response(
        &mut self,
        request: &Self,
        server_limit: u16,
    ) -> Result<(), WireError> {
        if request.has_edns() || !request.checking_disabled() {
            return Err(WireError::InvalidMessage);
        }
        self.check_positive_a_answer(request)?;
        self.0.metadata.id = request.id();
        self.shape_recursive_response(request, server_limit)?;
        self.0.metadata.authentic_data = false;
        self.0
            .answers
            .retain(|record| record.record_type() == RecordType::A);
        self.check_public()
    }

    /// Keep a structurally checked bogus A answer for an EDNS client that
    /// explicitly disabled checking. Local validation status remains clear;
    /// the caller adds only independently established EDE diagnostics.
    pub fn shape_checking_disabled_bogus_edns_a_response(
        &mut self,
        request: &Self,
        server_limit: u16,
    ) -> Result<(), WireError> {
        if !request.has_edns() || !request.checking_disabled() {
            return Err(WireError::InvalidMessage);
        }
        self.check_positive_a_answer(request)?;
        let client_do = request
            .0
            .edns
            .as_ref()
            .is_some_and(|edns| edns.flags().dnssec_ok);
        let diagnostics: Vec<_> = self.response_ede().map(<[u8]>::to_vec).collect();
        self.0.metadata.id = request.id();
        self.shape_recursive_response(request, server_limit)?;
        self.0.metadata.authentic_data = false;
        if !client_do {
            self.0
                .answers
                .retain(|record| record.record_type() == RecordType::A);
        }
        let mut edns = response_edns(server_limit);
        edns.set_dnssec_ok(client_do);
        self.0.edns = Some(edns);
        for data in diagnostics {
            self.append_response_ede(&data)?;
        }
        self.check_public()
    }

    fn check_positive_a_answer(&self, request: &Self) -> Result<(), WireError> {
        let Some((name, DNSClass::IN, RecordType::A)) = request.single_question() else {
            return Err(WireError::InvalidMessage);
        };
        if !self
            .0
            .answers
            .iter()
            .any(|record| record.record_type() == RecordType::A)
            || self.0.answers.iter().any(|record| {
                record.name != *name
                    || record.dns_class != DNSClass::IN
                    || !matches!(record.record_type(), RecordType::A | RecordType::RRSIG)
            })
            || !self.0.authorities.is_empty()
            || !self.0.additionals.is_empty()
            || self.response_code() != ResponseCode::NoError
            || self.ecs_option()?.is_some()
        {
            return Err(WireError::InvalidMessage);
        }
        Ok(())
    }

    /// Conservative positive A cache admission. A response with DNSSEC,
    /// diagnostics, extra records or client validation flags is left to the
    /// fuller S05 cache rather than losing information on a warm reply.
    pub fn eligible_unsigned_a_cache_query(&self) -> bool {
        self.is_request()
            && self.is_standard_query()
            && !self.is_signed()
            && !self.0.metadata.checking_disabled
            && !self
                .0
                .edns
                .as_ref()
                .is_some_and(|edns| edns.flags().dnssec_ok)
            && self.request_ecs().is_ok()
            && matches!(
                self.single_question(),
                Some((_, DNSClass::IN, RecordType::A))
            )
    }

    pub fn cacheable_unsigned_a_ttl(&self, request: &Self) -> Option<u32> {
        if !request.eligible_unsigned_a_cache_query() {
            return None;
        }
        let client_ecs = request.request_ecs().ok()?;
        let response_ecs = self.ecs_option().ok()?;
        if response_ecs.is_some_and(|response| {
            client_ecs.is_none_or(|client| {
                response.address != client.address || response.source_prefix != client.source_prefix
            })
        }) {
            return None;
        }
        if !self.is_answer_to(request)
            || self.is_signed()
            || self.0.metadata.response_code != ResponseCode::NoError
            || self.0.metadata.truncation
            || self.0.metadata.authentic_data
            || !self.0.authorities.is_empty()
            || !self.0.additionals.is_empty()
            || self.0.answers.len() != 1
            || self.0.queries.len() != 1
        {
            return None;
        }
        if self.0.edns.as_ref().is_some_and(|edns| {
            edns.options().as_ref().iter().any(|(code, option)| {
                !matches!(
                    (code, option),
                    (EdnsCode::Subnet, EdnsOption::Subnet(_))
                        | (EdnsCode::Unknown(15), EdnsOption::Unknown(15, _))
                )
            })
        }) {
            return None;
        }
        let question = &self.0.queries[0];
        let answer = &self.0.answers[0];
        if question.query_type != RecordType::A
            || question.query_class != DNSClass::IN
            || answer.name != question.name
            || answer.dns_class != question.query_class
            || !matches!(answer.data, RData::A(_))
            || answer.ttl == 0
        {
            return None;
        }
        Some(answer.ttl)
    }

    /// Admit an unsigned SOA-backed NXDOMAIN or NODATA for an A question.
    /// The SOA owner must cover the question; referrals, signatures and
    /// unrelated EDNS options are kept out of this first negative cache path.
    pub fn cacheable_unsigned_negative_ttl(&self, request: &Self) -> Option<u32> {
        if !request.eligible_unsigned_a_cache_query()
            || !self.is_answer_to(request)
            || self.is_signed()
            || self.0.metadata.truncation
            || self.0.metadata.authentic_data
            || !matches!(
                self.0.metadata.response_code,
                ResponseCode::NXDomain | ResponseCode::NoError
            )
            || !self.0.answers.is_empty()
            || !self.0.additionals.is_empty()
        {
            return None;
        }
        let [soa] = self.0.authorities.as_slice() else {
            return None;
        };
        let question = &request.0.queries[0];
        let RData::SOA(data) = &soa.data else {
            return None;
        };
        if soa.dns_class != question.query_class || !soa.name.zone_of(&question.name) {
            return None;
        }
        let client_ecs = request.request_ecs().ok()?;
        let response_ecs = self.ecs_option().ok()?;
        if response_ecs.is_some_and(|response| {
            client_ecs.is_none_or(|client| {
                response.address != client.address || response.source_prefix != client.source_prefix
            })
        }) || self.0.edns.as_ref().is_some_and(|edns| {
            edns.options()
                .as_ref()
                .iter()
                .any(|(code, option)| match (code, option) {
                    (EdnsCode::Subnet, EdnsOption::Subnet(_)) => false,
                    // RFC 8914 EDE is supplemental to the DNS result.
                    // A malformed diagnostic does not invalidate a covering SOA.
                    (EdnsCode::Unknown(15), EdnsOption::Unknown(15, _)) => false,
                    _ => true,
                })
        }) {
            return None;
        }
        let ttl = soa.ttl.min(data.minimum);
        (ttl > 0).then_some(ttl)
    }

    /// Rebind one admitted unsigned A answer to another client transaction.
    /// Callers must keep the original reply's ECS provenance beside the
    /// cached answer and set the new public scope after rebinding.
    pub fn rebind_cached_unsigned_a(
        &self,
        original_request: &Self,
        new_request: &Self,
        age_seconds: u64,
        server_limit: u16,
    ) -> Option<Self> {
        self.rebind_cached_unsigned_a_after(
            original_request,
            new_request,
            Duration::from_secs(age_seconds),
            server_limit,
        )
    }

    /// Like [`Self::rebind_cached_unsigned_a`] with subsecond age.
    /// Reject actual expiry before rounding the TTL for the client.
    pub fn rebind_cached_unsigned_a_after(
        &self,
        original_request: &Self,
        new_request: &Self,
        elapsed: Duration,
        server_limit: u16,
    ) -> Option<Self> {
        let ttl = self.cacheable_unsigned_a_ttl(original_request)?;
        if self.0.queries != new_request.0.queries
            || new_request.0.metadata.checking_disabled
            || new_request
                .0
                .edns
                .as_ref()
                .is_some_and(|edns| edns.flags().dnssec_ok)
            || new_request.request_ecs().is_err()
            || elapsed >= Duration::from_secs(u64::from(ttl))
            || server_limit < 512
        {
            return None;
        }
        let mut reply = self.clone();
        reply.0.metadata.id = new_request.id();
        reply.0.queries.clone_from(&new_request.0.queries);
        reply.0.answers[0].ttl = remaining_ttl(ttl, elapsed);
        // Client-specific OPT fields cannot be replayed from the first user.
        reply.0.edns = new_request
            .0
            .edns
            .as_ref()
            .map(|_| response_edns(server_limit));
        reply
            .shape_recursive_response(new_request, server_limit)
            .ok()?;
        Some(reply)
    }

    /// Rebind one SOA-backed negative result without replaying the first
    /// client's ECS address. EDE diagnostics are retained for EDNS clients.
    pub fn rebind_cached_unsigned_negative(
        &self,
        original_request: &Self,
        new_request: &Self,
        age_seconds: u64,
        server_limit: u16,
    ) -> Option<Self> {
        self.rebind_cached_unsigned_negative_after(
            original_request,
            new_request,
            Duration::from_secs(age_seconds),
            server_limit,
        )
    }

    /// Like [`Self::rebind_cached_unsigned_negative`] with subsecond age.
    /// Reject actual expiry before rounding the TTL for the client.
    pub fn rebind_cached_unsigned_negative_after(
        &self,
        original_request: &Self,
        new_request: &Self,
        elapsed: Duration,
        server_limit: u16,
    ) -> Option<Self> {
        let ttl = self.cacheable_unsigned_negative_ttl(original_request)?;
        if self.0.queries != new_request.0.queries
            || !new_request.eligible_unsigned_a_cache_query()
            || elapsed >= Duration::from_secs(u64::from(ttl))
            || server_limit < 512
        {
            return None;
        }
        let mut reply = self.clone();
        reply.0.metadata.id = new_request.id();
        reply.0.queries.clone_from(&new_request.0.queries);
        reply.0.authorities[0].ttl = remaining_ttl(ttl, elapsed);
        if let Some(edns) = reply.0.edns.as_mut() {
            edns.options_mut().remove(EdnsCode::Subnet);
        }
        reply
            .shape_recursive_response(new_request, server_limit)
            .ok()?;
        Some(reply)
    }

    /// Format an expired unsigned cache entry after the resolver has waited
    /// for a refresh. This is never used for signed or unvalidated DNSSEC data.
    pub fn rebind_stale_unsigned(
        &self,
        original_request: &Self,
        new_request: &Self,
        stale_ttl: u32,
        server_limit: u16,
    ) -> Option<Self> {
        if stale_ttl == 0
            || server_limit < 512
            || !new_request.eligible_unsigned_a_cache_query()
            || self.0.queries != new_request.0.queries
        {
            return None;
        }
        let positive = self.cacheable_unsigned_a_ttl(original_request).is_some();
        let negative = self
            .cacheable_unsigned_negative_ttl(original_request)
            .is_some();
        if !positive && !negative {
            return None;
        }
        let mut reply = self.clone();
        reply.0.metadata.id = new_request.id();
        reply.0.queries.clone_from(&new_request.0.queries);
        if positive {
            reply.0.answers[0].ttl = stale_ttl;
        } else {
            reply.0.authorities[0].ttl = stale_ttl;
        }
        reply.0.edns = new_request
            .0
            .edns
            .as_ref()
            .map(|_| response_edns(server_limit));
        reply
            .shape_recursive_response(new_request, server_limit)
            .ok()?;
        if let Some(edns) = reply.0.edns.as_mut() {
            let ede = if reply.0.metadata.response_code == ResponseCode::NXDomain {
                19u16
            } else {
                3u16
            };
            let name = new_request.0.queries[0].name.to_ascii();
            let text = format!("{} A IN", name.trim_end_matches('.'));
            let mut data = Vec::with_capacity(2 + text.len());
            data.extend_from_slice(&ede.to_be_bytes());
            data.extend_from_slice(text.as_bytes());
            edns.options_mut().insert(EdnsOption::Unknown(15, data));
        }
        Some(reply)
    }

    /// Rebind one in-flight unsigned A reply when the two complete requests
    /// differ only in their transaction ID. The caller must keep both requests
    /// so response data cannot be routed across EDNS or policy differences.
    pub fn rebind_shared_unsigned_a(
        &self,
        original_request: &Self,
        new_request: &Self,
    ) -> Option<Self> {
        if self.is_signed()
            || !self.is_answer_to(original_request)
            || !original_request.eligible_unsigned_a_cache_query()
            || !new_request.eligible_unsigned_a_cache_query()
        {
            return None;
        }
        let mut original = original_request.encode_internal().ok()?;
        let mut new = new_request.encode_internal().ok()?;
        original[..2].fill(0);
        new[..2].fill(0);
        if original != new {
            return None;
        }
        let mut reply = self.clone();
        reply.0.metadata.id = new_request.id();
        Some(reply)
    }

    /// Multi-target work can share case variants and EDNS payloads at or above
    /// the server limit. Smaller limits stay distinct
    /// because they can change the client's encoded UDP response.
    pub fn unsigned_a_sharing_key_at_limit(&self, server_limit: u16) -> Result<Vec<u8>, WireError> {
        if server_limit < 512 {
            return Err(WireError::InvalidUdpLimit);
        }
        if !self.eligible_unsigned_a_cache_query() {
            return Err(WireError::InvalidMessage);
        }
        let mut request = self.clone();
        let question = request
            .0
            .queries
            .first_mut()
            .ok_or(WireError::InvalidMessage)?;
        question.set_name(question.name().to_lowercase());
        if let Some(edns) = request.0.edns.as_mut()
            && edns.max_payload() >= server_limit
        {
            edns.set_max_payload(server_limit);
        }
        let mut wire = request.encode_internal()?;
        wire[..2].fill(0);
        Ok(wire)
    }

    pub fn rebind_shared_unsigned_a_at_limit(
        &self,
        original_request: &Self,
        new_request: &Self,
        server_limit: u16,
    ) -> Option<Self> {
        if self.is_signed()
            || !self.is_answer_to(original_request)
            || original_request
                .unsigned_a_sharing_key_at_limit(server_limit)
                .ok()?
                != new_request
                    .unsigned_a_sharing_key_at_limit(server_limit)
                    .ok()?
        {
            return None;
        }
        let mut reply = self.clone();
        reply.0.metadata.id = new_request.id();
        reply.0.queries.clone_from(&new_request.0.queries);
        reply
            .shape_recursive_response(new_request, server_limit)
            .ok()?;
        Some(reply)
    }

    pub fn truncated_reply(
        &self,
        status: ResponseCode,
        authoritative: bool,
        recursion_available: bool,
        udp_limit: u16,
    ) -> Self {
        let mut reply = self.reply(status, recursion_available, udp_limit);
        reply.0.metadata.truncation = true;
        reply.0.metadata.authoritative = authoritative;
        reply
    }

    pub fn format_error(bytes: &[u8], recursion_available: bool) -> Option<Self> {
        let header = Header::read(&mut BinDecoder::new(bytes)).ok()?;
        (header.metadata.message_type == MessageType::Query).then(|| {
            Self::error_from_header(&header.metadata, ResponseCode::FormErr, recursion_available)
        })
    }

    fn error_from_header(
        header: &hickory_proto::op::Metadata,
        status: ResponseCode,
        recursion_available: bool,
    ) -> Self {
        let mut reply = Message::error_msg(header.id, header.op_code, status);
        reply.metadata.recursion_desired = header.recursion_desired;
        reply.metadata.recursion_available = recursion_available;
        reply.metadata.checking_disabled = header.checking_disabled;
        Self(reply)
    }

    /// Retain the numeric type and original RDATA bytes for unknown records.
    pub fn opaque_records(&self) -> impl Iterator<Item = (u16, &[u8])> {
        self.records()
            .filter_map(|record| opaque_rdata(&record.data))
    }

    /// Decode private records for migration without exposing them to the client boundary.
    pub fn private_records(
        &self,
    ) -> impl Iterator<Item = (PrivateType, Result<PrivateRdata<'_>, PrivateRdataError>)> {
        self.opaque_records().filter_map(|(code, bytes)| {
            let kind = PrivateType::from_code(code)?;
            Some((kind, PrivateRdata::decode(kind, bytes)))
        })
    }

    /// Encode unsigned records for offline migration or replay.
    pub fn encode_internal(&self) -> Result<Vec<u8>, WireError> {
        self.encode_exact(u16::MAX)
    }

    fn encode_exact(&self, limit: u16) -> Result<Vec<u8>, WireError> {
        if self.is_signed() {
            return Err(WireError::SignedMessage);
        }
        let mut encoded = Vec::with_capacity(512.min(usize::from(limit)));
        let mut encoder = BinEncoder::new(&mut encoded);
        encoder.set_max_size(limit);
        self.0.emit(&mut encoder).map_err(|error| {
            if matches!(error, ProtoError::MaxBufferSizeExceeded(_)) {
                WireError::Oversized
            } else {
                WireError::CannotEncode
            }
        })?;
        // Hickory's encoder can emit a truncated packet if recompression grows
        // beyond its buffer limit. Replay must preserve each record.
        let header =
            Header::read(&mut BinDecoder::new(&encoded)).map_err(|_| WireError::CannotEncode)?;
        if usize::from(header.counts.queries) != self.0.queries.len()
            || usize::from(header.counts.answers) != self.0.answers.len()
            || usize::from(header.counts.authorities) != self.0.authorities.len()
            || usize::from(header.counts.additionals)
                != self.0.additionals.len() + usize::from(self.0.edns.is_some())
        {
            return Err(WireError::Oversized);
        }
        Ok(encoded)
    }

    /// Reject private policy records before they can leave the ordinary client boundary.
    pub fn encode_public(&self) -> Result<Vec<u8>, WireError> {
        self.check_public()?;
        self.encode_internal()
    }

    /// Encode an unsigned UDP reply within the request's negotiated payload size.
    /// Drop extended diagnostics first. For MX, SRV, SVCB and HTTPS, retry without glue.
    pub fn encode_public_udp(
        &self,
        request: &Self,
        server_limit: u16,
    ) -> Result<Vec<u8>, WireError> {
        if server_limit < 512 {
            return Err(WireError::InvalidUdpLimit);
        }
        if !self.is_answer_to(request) {
            return Err(WireError::InvalidMessage);
        }
        self.check_public()?;
        let limit = server_limit.min(request.0.max_payload());
        // A capped encoder can choose different compression pointers and grow
        // a packet that fits when encoded normally. Preserve the complete
        // packet whenever that bounded form already fits the negotiated size.
        match self.encode_public() {
            Ok(full) if full.len() <= usize::from(limit) => return Ok(full),
            Ok(_) | Err(WireError::Oversized) => {}
            Err(error) => return Err(error),
        }
        match self.encode_exact(limit) {
            Err(WireError::Oversized) => {}
            result => return result,
        }
        // RFC 8914 puts supplemental EDE after other response data when truncating.
        // Removing every EDE option bounds this retry to one pass.
        let ede = EdnsCode::Unknown(policy::EDE_OPTION);
        if self
            .0
            .edns
            .as_ref()
            .is_some_and(|edns| edns.options().get(ede).is_some())
        {
            let mut answer = self.clone();
            if let Some(edns) = answer.0.edns.as_mut() {
                edns.options_mut().remove(ede);
            }
            answer.0.metadata.truncation = true;
            return answer.encode_public_udp(request, server_limit);
        }
        if !self.0.additionals.is_empty()
            && self.0.queries.first().is_some_and(|query| {
                matches!(
                    query.query_type,
                    RecordType::MX | RecordType::SRV | RecordType::SVCB | RecordType::HTTPS
                )
            })
        {
            let mut answer = self.0.clone();
            answer.additionals.clear();
            match Self(answer).encode_exact(limit) {
                Err(WireError::Oversized) => {}
                result => return result,
            }
        }
        let mut truncated = self.0.truncate();
        truncated.edns = request.0.edns.as_ref().map(|_| response_edns(server_limit));
        Self(truncated).encode_exact(limit)
    }

    fn check_public(&self) -> Result<(), WireError> {
        for record in self.records() {
            if let Some(kind) = PrivateType::from_code(record.record_type().into()) {
                return Err(WireError::PrivateRecord(kind));
            }
        }
        Ok(())
    }

    fn records(&self) -> impl Iterator<Item = &Record> {
        self.0
            .answers
            .iter()
            .chain(&self.0.authorities)
            .chain(&self.0.additionals)
    }
}

fn response_edns(server_limit: u16) -> Edns {
    let mut edns = Edns::new();
    edns.set_max_payload(server_limit);
    edns
}

// S02-DECODE-002. Limit total compression work before allocating any sections.
// A question needs at least a root and four bytes, a record a root and ten.
// Hickory 0.26.4 reads at most three names per RR (owner and two SOA names)
// and limits each expanded name to 255 wire bytes. Recheck on codec changes.
const MAX_POINTER_WORK: usize = 4 * 1024 * 1024;

fn within_decode_budget(bytes: &[u8], header: &Header, limit: usize) -> bool {
    let counts = &header.counts;
    let questions = usize::from(counts.queries);
    let records = usize::from(counts.answers)
        + usize::from(counts.authorities)
        + usize::from(counts.additionals);
    if 12 + questions * 5 + records * 11 > bytes.len() {
        return false;
    }

    // Each pointer target is a strictly earlier 14-bit offset. The cheap bound
    // covers small messages without a second scan.
    let names = questions + 3 * records;
    let upper_bound = names * bytes.len().min(1 << 14);
    if upper_bound <= limit {
        #[cfg(test)]
        measure::note(|w| w.pointer_bound += upper_bound);
        return true;
    }

    // A chain's target..pointer spans are disjoint: Hickory requires the
    // referenced name to precede the referring name without overlap. Greedily
    // selecting the earliest finishing spans bounds the length of any chain.
    // Count possible spans, never follow them. This is conservative because
    // unrelated fields can resemble offsets. Opaque RDATA remains untouched.
    let mut end = 0;
    let mut hops = 0;
    for (offset, pair) in bytes.windows(2).enumerate() {
        #[cfg(test)]
        measure::note(|w| w.scanned_pairs += 1);
        if pair[0] & 0xc0 != 0xc0 {
            continue;
        }
        let target = usize::from(u16::from_be_bytes([pair[0], pair[1]]) & 0x3fff);
        if target >= end && target < offset {
            end = offset;
            hops += 1;
            #[cfg(test)]
            measure::note(|w| w.pointer_bound += names);
            if hops * names > limit {
                return false;
            }
        }
    }
    true
}

// Read each section once, including RFC 3597 empty opaque records. Hickory's
// UPDATE mode permits zero-length placeholders, so check them against the
// original opcode below. This avoids restarting the decoder on an empty RR.
fn read_sections(decoder: &mut BinDecoder<'_>, header: Header) -> Result<Message, DecodeError> {
    #[cfg(test)]
    measure::note(|w| w.passes += 1);
    let Header {
        mut metadata,
        counts,
    } = header;
    let mut queries = Vec::with_capacity(usize::from(counts.queries.min(8)));
    for _ in 0..counts.queries {
        queries.push(Query::read(decoder)?);
    }
    let (mut answers, _, _) =
        Message::read_records(decoder, usize::from(counts.answers), false, OpCode::Update)?;
    let (mut authorities, _, _) = Message::read_records(
        decoder,
        usize::from(counts.authorities),
        false,
        OpCode::Update,
    )?;
    let (mut additionals, edns, signature) = Message::read_records(
        decoder,
        usize::from(counts.additionals),
        true,
        OpCode::Update,
    )?;
    for record in answers
        .iter_mut()
        .chain(&mut authorities)
        .chain(&mut additionals)
    {
        #[cfg(test)]
        measure::note(|w| w.records_checked += 1);
        if metadata.op_code != OpCode::Update
            && let RData::Update0(code) = record.data
        {
            if !matches!(code, RecordType::Unknown(_)) {
                return Err(DecodeError::InvalidEmptyRecord);
            }
            #[cfg(test)]
            measure::note(|w| w.empty_conversions += 1);
            record.data = RData::Unknown {
                code,
                rdata: NULL::new(),
            };
        }
    }
    if let Some(opt) = &edns {
        metadata.merge_response_code(opt.rcode_high());
    }
    let mut message = Message::new(metadata.id, metadata.message_type, metadata.op_code);
    message.metadata = metadata;
    message.queries = queries;
    message.answers = answers;
    message.authorities = authorities;
    message.additionals = additionals;
    message.edns = edns;
    message.signature = signature;
    Ok(message)
}

pub(crate) fn opaque_rdata(data: &RData) -> Option<(u16, &[u8])> {
    match data {
        RData::Unknown { code, rdata } => Some((u16::from(*code), rdata.anything.as_slice())),
        RData::Update0(RecordType::Unknown(code)) => Some((*code, &[])),
        _ => None,
    }
}

#[cfg(test)]
mod measure;
