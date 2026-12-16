use std::io;
use std::sync::Arc;

use hickory_resolver::proto::{
    dnssec::{Proof, rdata::RRSIG},
    op::{Message, Query},
    rr::{RData, Record, RecordType, SerialNumber},
};
use serde::{Serializer, ser::SerializeStruct};
use time::OffsetDateTime;

use super::{AnswerData, LookupAnswer};

#[derive(Debug, PartialEq, Eq)]
pub struct Authentication {
    signature: Record<RRSIG>,
}

impl Authentication {
    pub fn signature(&self) -> &Record<RRSIG> {
        &self.signature
    }

    pub fn remaining_at(&self, unix_second: u32) -> Option<u32> {
        let current = SerialNumber::new(unix_second);
        let input = self.signature.data.input();
        (current >= input.sig_inception && current < input.sig_expiration)
            .then(|| input.sig_expiration.get().wrapping_sub(unix_second))
    }
}

pub(super) fn serialize_authentication<S: Serializer>(
    authentication: &Authentication,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let input = authentication.signature.data.input();
    let mut fields = serializer.serialize_struct("Authentication", 3)?;
    fields.serialize_field("type_covered", &u16::from(input.type_covered))?;
    fields.serialize_field("algorithm", &u8::from(input.algorithm))?;
    fields.serialize_field("original_ttl", &input.original_ttl)?;
    fields.end()
}

pub fn unix_second() -> u32 {
    OffsetDateTime::now_utc().unix_timestamp() as u32
}

pub(super) fn authenticated_address(
    response: &Message,
    query: &Query,
) -> io::Result<Option<LookupAnswer>> {
    let Some((answer, address)) = response
        .answers
        .iter()
        .find_map(|record| match record.data {
            RData::A(address) if record.proof == Proof::Secure => Some((record, address.0)),
            _ => None,
        })
    else {
        return Ok(None);
    };
    if answer.name != *query.name()
        || answer.dns_class != query.query_class()
        || query.query_type() != RecordType::A
        || response.answers.len() != 2
        || !response.authorities.is_empty()
    {
        return Err(io::Error::other(
            "authenticated response needs one A RRset and its RRSIG",
        ));
    }
    let signature = response
        .answers
        .iter()
        .find_map(|record| {
            let signature = record.try_borrow::<RRSIG>()?;
            (record.name == answer.name
                && record.dns_class == answer.dns_class
                && record.proof == Proof::Secure
                && signature.data().input().type_covered == RecordType::A)
                .then(|| signature.to_owned())
        })
        .ok_or_else(|| {
            io::Error::other("authenticated A answer has no matching validated RRSIG")
        })?;
    let authentication = Authentication { signature };
    let lifetime = authentication.remaining_at(unix_second()).ok_or_else(|| {
        io::Error::other("validated A signature is outside its validity interval")
    })?;
    let ttl = answer
        .ttl
        .min(authentication.signature.ttl)
        .min(authentication.signature.data.input().original_ttl)
        .min(lifetime);
    Ok(Some(LookupAnswer {
        data: AnswerData::AuthenticatedAddress {
            address,
            authentication: Arc::new(authentication),
        },
        ttl,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_resolver::proto::{
        dnssec::{Algorithm, rdata::sig::SigInput},
        rr::Name,
    };

    #[test]
    fn signature_must_be_inside_its_window_across_serial_wrap() {
        let signer = Name::from_ascii("lab.example.com.").unwrap();
        let signature = RRSIG::from_sig(
            SigInput {
                type_covered: RecordType::A,
                algorithm: Algorithm::ED25519,
                num_labels: 3,
                original_ttl: 1,
                sig_expiration: SerialNumber::new(2),
                sig_inception: SerialNumber::new(u32::MAX - 1),
                key_tag: 0,
                signer_name: signer.clone(),
            },
            vec![],
        );
        let authentication = Authentication {
            signature: Record::from_rdata(signer, 1, signature),
        };
        assert_eq!(authentication.remaining_at(u32::MAX - 2), None);
        assert_eq!(authentication.remaining_at(u32::MAX - 1), Some(4));
        assert_eq!(authentication.remaining_at(0), Some(2));
        assert_eq!(authentication.remaining_at(1), Some(1));
        assert_eq!(authentication.remaining_at(2), None);
        assert_eq!(authentication.remaining_at(3), None);
    }
}
