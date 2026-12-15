//! DNS packet framing and the boundary between private records and client replies.

use std::fmt;

use hickory_proto::op::{Header, Message};
use hickory_proto::rr::{RData, Record};
use hickory_proto::serialize::binary::{BinDecodable, BinDecoder};

use crate::private_rdata::{PrivateRdata, PrivateRdataError};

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
        if bytes.len() > MAX_DNS_PAYLOAD {
            return Err(WireError::Oversized);
        }
        let mut decoder = BinDecoder::new(bytes);
        let message = Message::read(&mut decoder).map_err(|_| WireError::InvalidMessage)?;
        if !decoder.is_empty() {
            return Err(WireError::TrailingBytes);
        }
        Ok(Self(message))
    }

    /// Retain the numeric type and original RDATA bytes for unknown records.
    pub fn opaque_records(&self) -> impl Iterator<Item = (u16, &[u8])> {
        self.records().filter_map(|record| match &record.data {
            RData::Unknown { code, rdata } => Some((u16::from(*code), rdata.anything.as_slice())),
            _ => None,
        })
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
        if self.0.signature.is_some() {
            return Err(WireError::SignedMessage);
        }
        let encoded = self.0.to_vec().map_err(|_| WireError::CannotEncode)?;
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
        for record in self.records() {
            if let Some(kind) = PrivateType::from_code(record.record_type().into()) {
                return Err(WireError::PrivateRecord(kind));
            }
        }
        self.encode_internal()
    }

    fn records(&self) -> impl Iterator<Item = &Record> {
        self.0
            .answers
            .iter()
            .chain(&self.0.authorities)
            .chain(&self.0.additionals)
    }
}
