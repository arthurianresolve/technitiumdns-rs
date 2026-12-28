//! DNS encoding without transaction-level signatures. Keep original RRsets available for TCP retry.
use hickory_proto::ProtoError;
use hickory_proto::op::{Edns, Metadata, Query, emit_message_parts};
use hickory_proto::rr::rdata::opt::EdnsCode;
use hickory_proto::rr::{Record, RecordType};
use hickory_proto::serialize::binary::BinEncoder;

use super::{Datagram, WireError, policy, response_edns};

/// A borrowed view lets the UDP retries omit sections without cloning their
/// records. Only the flags and, when removing diagnostics, the OPT change.
struct Sections<'a> {
    metadata: Metadata,
    questions: &'a [Query],
    answers: &'a [Record],
    authorities: &'a [Record],
    additionals: &'a [Record],
    edns: Option<&'a Edns>,
}

impl Sections<'_> {
    /// Budget the finished wire image at every retry. A name is written in
    /// full before the encoder replaces it with a pointer. Limiting scratch
    /// space to the UDP budget can discard an RRset that fits after compression.
    /// The encoder still enforces the DNS frame limit of 65535 bytes.
    fn write(&self, wire: &mut Vec<u8>, limit: u16) -> Result<(), WireError> {
        wire.clear();
        let header = emit_message_parts(
            &self.metadata,
            &mut self.questions.iter(),
            &mut self.answers.iter(),
            &mut self.authorities.iter(),
            &mut self.additionals.iter(),
            self.edns,
            None,
            &mut BinEncoder::new(wire),
        )
        .map_err(|error| match error {
            ProtoError::MaxBufferSizeExceeded(_) => WireError::Oversized,
            _ => WireError::CannotEncode,
        })?;
        // Hickory may report success with a partial section at the frame limit.
        // Never allow that partial packet to stand in for the selected RRsets.
        if wire.len() > usize::from(limit)
            || usize::from(header.counts.queries) != self.questions.len()
            || usize::from(header.counts.answers) != self.answers.len()
            || usize::from(header.counts.authorities) != self.authorities.len()
            || usize::from(header.counts.additionals)
                != self.additionals.len() + usize::from(self.edns.is_some())
        {
            return Err(WireError::Oversized);
        }
        Ok(())
    }

    fn fits(&self, wire: &mut Vec<u8>, limit: u16) -> Result<bool, WireError> {
        match self.write(wire, limit) {
            Ok(()) => Ok(true),
            Err(WireError::Oversized) => Ok(false),
            Err(error) => Err(error),
        }
    }
}

impl Datagram {
    fn unsigned_sections(&self) -> Result<Sections<'_>, WireError> {
        if self.is_signed() {
            return Err(WireError::SignedMessage);
        }
        Ok(Sections {
            metadata: self.0.metadata,
            questions: &self.0.queries,
            answers: &self.0.answers,
            authorities: &self.0.authorities,
            additionals: &self.0.additionals,
            edns: self.0.edns.as_ref(),
        })
    }

    /// Encode a message without a transaction signature for offline migration
    /// or replay. DNSSEC RRSIG records remain ordinary DNS section records;
    /// SIG(0) and TSIG messages require their original wire image.
    pub fn encode_internal(&self) -> Result<Vec<u8>, WireError> {
        let mut wire = Vec::new();
        self.unsigned_sections()?.write(&mut wire, u16::MAX)?;
        Ok(wire)
    }

    /// Reject private policy records before they can leave the ordinary client boundary.
    pub fn encode_public(&self) -> Result<Vec<u8>, WireError> {
        self.check_public()?;
        self.encode_internal()
    }

    /// Encode a UDP reply without a transaction signature within the request's
    /// negotiated payload size. DNSSEC RRSIG records are preserved with their
    /// complete RRsets when they fit; an oversized response is truncated by
    /// whole sections. SIG(0) and TSIG messages are rejected because rewriting
    /// their wire image would invalidate transaction authentication.
    ///
    /// If the response exceeds budget, remove EDE diagnostics before reducing
    /// DNS record sections and mark the UDP response TC. For MX, SRV, SVCB and
    /// HTTPS, retry without glue before discarding answers. Removing glue alone
    /// leaves TC unchanged. Each attempt starts with a fresh compression table
    /// and reuses the same output buffer. A request without EDNS has the
    /// 512-byte DNS/UDP limit, and its reply never gains an OPT record. Every
    /// retry is sized after compression so complete answers and authority
    /// records can be retained when they fit.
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
        let mut reply = self.unsigned_sections()?;
        let mut wire = Vec::new();
        if reply.fits(&mut wire, limit)? {
            return Ok(wire);
        }
        let ede = EdnsCode::Unknown(policy::EDE_OPTION);
        let mut stripped;
        if let Some(opt) = reply.edns
            && opt.options().get(ede).is_some()
        {
            stripped = opt.clone();
            stripped.options_mut().remove(ede);
            reply.edns = Some(&stripped);
            reply.metadata.truncation = true;
            if reply.fits(&mut wire, limit)? {
                return Ok(wire);
            }
        }
        if !reply.additionals.is_empty()
            && reply.questions.first().is_some_and(|query| {
                matches!(
                    query.query_type,
                    RecordType::MX | RecordType::SRV | RecordType::SVCB | RecordType::HTTPS
                )
            })
        {
            reply.additionals = &[];
            if reply.fits(&mut wire, limit)? {
                return Ok(wire);
            }
        }
        let opt = request.has_edns().then(|| response_edns(server_limit));
        reply.metadata.truncation = true;
        reply.answers = &[];
        reply.authorities = &[];
        reply.additionals = &[];
        reply.edns = opt.as_ref();
        reply.write(&mut wire, limit)?;
        Ok(wire)
    }
}
