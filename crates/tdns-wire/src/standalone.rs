//! An individual wire record without a DNS message header.

use std::{fmt, net::Ipv4Addr};

use hickory_proto::rr::{Name, RData, Record};
use hickory_proto::serialize::binary::{BinDecodable, BinDecoder};

use crate::datagram::{PrivateType, WireError, opaque_rdata};
use crate::private_rdata::{PrivateRdata, PrivateRdataError};

pub struct StandaloneRecord(Record);

impl fmt::Debug for StandaloneRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StandaloneRecord")
            .field("code", &self.code())
            .field("class", &self.class())
            .field("ttl", &self.ttl())
            .finish_non_exhaustive()
    }
}

impl StandaloneRecord {
    /// Decode one RR in an on-disk stream and return the unconsumed bytes.
    pub fn read_prefix(bytes: &[u8]) -> Result<(Self, &[u8]), WireError> {
        let mut reader = BinDecoder::new(bytes);
        let record = Record::read(&mut reader).map_err(|_| WireError::InvalidMessage)?;
        Ok((Self(record), &bytes[reader.index()..]))
    }

    pub fn owner(&self) -> &Name {
        &self.0.name
    }

    pub fn code(&self) -> u16 {
        self.0.record_type().into()
    }

    pub fn class(&self) -> u16 {
        self.0.dns_class.into()
    }

    pub fn ttl(&self) -> u32 {
        self.0.ttl
    }

    pub fn soa_serial(&self) -> Option<u32> {
        match &self.0.data {
            RData::SOA(soa) => Some(soa.serial),
            _ => None,
        }
    }

    pub fn ipv4_address(&self) -> Option<Ipv4Addr> {
        match &self.0.data {
            RData::A(address) => Some(address.0),
            _ => None,
        }
    }

    /// None: non-private. Some(Err): malformed/unsupported private RDATA.
    pub fn private_rdata(&self) -> Option<Result<PrivateRdata<'_>, PrivateRdataError>> {
        let (code, data) = opaque_rdata(&self.0.data)?;
        Some(PrivateRdata::decode(PrivateType::from_code(code)?, data))
    }
}
