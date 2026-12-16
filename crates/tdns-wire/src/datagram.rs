//! DNS packet framing and the boundary between private records and client replies.

use std::fmt;

use hickory_proto::ProtoError;
use hickory_proto::op::{Edns, Header, Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::NULL;
use hickory_proto::rr::rdata::opt::EdnsCode;
use hickory_proto::rr::{Name, RData, Record};
use hickory_proto::serialize::binary::{
    BinDecodable, BinDecoder, BinEncodable, BinEncoder, DecodeError,
};

use crate::private_rdata::{PrivateRdata, PrivateRdataError};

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
            Self::PrivateRecord(kind) => write!(
                f,
                "record type {} belongs to internal DNS policy",
                kind.code()
            ),
        }
    }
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
        if !within_decode_budget(bytes, &header, limit) {
            return Err(WireError::InvalidMessage);
        }
        let message = read_sections(&mut decoder, header).map_err(|_| WireError::InvalidMessage)?;
        if !decoder.is_empty() {
            return Err(WireError::TrailingBytes);
        }
        Ok(Self(message))
    }

    pub fn id(&self) -> u16 {
        self.0.metadata.id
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

    pub fn single_question(&self) -> Option<(&Name, DNSClass, RecordType)> {
        let [question] = self.0.queries.as_slice() else {
            return None;
        };
        Some((&question.name, question.query_class, question.query_type))
    }

    pub fn edns_version(&self) -> Option<u8> {
        self.0.edns.as_ref().map(Edns::version)
    }

    pub fn is_signed(&self) -> bool {
        self.0.signature.is_some()
            || self
                .0
                .additionals
                .iter()
                .any(|record| matches!(record.record_type(), RecordType::TSIG | RecordType::SIG))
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
    if names * bytes.len().min(1 << 14) <= limit {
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
        if pair[0] & 0xc0 != 0xc0 {
            continue;
        }
        let target = usize::from(u16::from_be_bytes([pair[0], pair[1]]) & 0x3fff);
        if target >= end && target < offset {
            end = offset;
            hops += 1;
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
        if metadata.op_code != OpCode::Update
            && let RData::Update0(code) = record.data
        {
            if !matches!(code, RecordType::Unknown(_)) {
                return Err(DecodeError::InvalidEmptyRecord);
            }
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
mod tests {
    use super::*;

    #[test]
    fn q036_decode_budget_counts_whole_frame_including_empty_records() {
        // One question and two records reserve seven name slots. Both
        // pointers refer to the same suffix and cannot be successive hops.
        let mut bytes = vec![0, 1, 0x84, 0, 0, 1, 0, 2, 0, 0, 0, 0];
        bytes.extend_from_slice(b"\x01a\0\0\x01\0\x01");
        let suffix = u8::try_from(bytes.len()).unwrap();
        bytes.extend_from_slice(b"\xc0\x0c\xfd\xe8\0\x01\0\0\0\x01\0\0");
        let owner = bytes.len();
        bytes.extend_from_slice(b"\xc0\x0c\0\x01\0\x01\0\0\0\x01\0\x04\x7f\0\0\x01");
        assert_eq!(
            Datagram::decode_with_budget(&bytes, 6).unwrap_err(),
            WireError::InvalidMessage
        );
        let original = Datagram::decode_with_budget(&bytes, 7)
            .unwrap()
            .encode_public()
            .unwrap();
        // Now the second owner uses a two-hop suffix. The same decoded
        // records require a different conservative bound on traversal.
        bytes[owner + 1] = suffix;
        assert_eq!(
            Datagram::decode_with_budget(&bytes, 13).unwrap_err(),
            WireError::InvalidMessage
        );
        assert_eq!(
            Datagram::decode_with_budget(&bytes, 14)
                .unwrap()
                .encode_public()
                .unwrap(),
            original
        );
        // With both owners spelled out the same records need no jumps.
        for offset in [owner, usize::from(suffix)] {
            bytes.splice(offset..offset + 2, *b"\x01a\0");
        }
        assert_eq!(
            Datagram::decode_with_budget(&bytes, 0)
                .unwrap()
                .encode_public()
                .unwrap(),
            original
        );
    }
}
