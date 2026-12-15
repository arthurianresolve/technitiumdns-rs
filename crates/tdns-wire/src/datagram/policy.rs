//! DNS wire representation of a synthesized core block response.

use hickory_proto::rr::rdata::opt::EdnsOption;
use hickory_proto::rr::rdata::{SOA, TXT};
use hickory_proto::rr::{Name, RData, Record, RecordType};

use super::{Datagram, ResponseCode, WireError};

pub(super) const EDE_OPTION: u16 = 15;
const EDE_BLOCKED: u16 = 15;

pub struct BlockingSoa {
    data: SOA,
    ttl: u32,
}

impl BlockingSoa {
    pub fn new(server: &str, ttl: u32) -> Result<Self, WireError> {
        let mut primary = Name::from_ascii(server).map_err(|_| WireError::InvalidMessage)?;
        if primary.is_root() {
            return Err(WireError::InvalidMessage);
        }
        primary.set_fqdn(true);
        let mailbox = Name::from_ascii("hostadmin")
            .and_then(|label| label.append_domain(&primary))
            .map_err(|_| WireError::InvalidMessage)?;
        Ok(Self {
            data: SOA::new(primary, mailbox, 1, 14400, 3600, 604800, ttl),
            ttl,
        })
    }

    pub fn reply(
        &self,
        query: &Datagram,
        parent_labels: usize,
        recursion_available: bool,
        udp_limit: u16,
        reports: Option<&[String]>,
    ) -> Option<Datagram> {
        let (name, class, record_type) = query.single_question()?;
        if record_type == RecordType::TXT
            && let Some(reports) = reports
        {
            let mut reply = query.reply(ResponseCode::NoError, false, udp_limit);
            reply.0.metadata.checking_disabled = false;
            for report in reports {
                let data = TXT::try_new(report.as_bytes().chunks(255)).ok()?;
                let mut record = Record::from_rdata(name.clone(), self.ttl, RData::TXT(data));
                record.dns_class = class;
                reply.0.add_answer(record);
            }
            return Some(reply);
        }
        let owner = name.trim_to(parent_labels).to_lowercase();
        let mut record = Record::from_rdata(owner, self.ttl, RData::SOA(self.data.clone()));
        record.dns_class = class;
        let mut reply = query.reply(
            ResponseCode::NXDomain,
            recursion_available && reports.is_none(),
            udp_limit,
        );
        reply.0.metadata.checking_disabled = false;
        reply.0.add_authority(record);
        if let (Some(edns), Some(reports)) = (reply.0.edns.as_mut(), reports) {
            for report in reports {
                let mut data = EDE_BLOCKED.to_be_bytes().to_vec();
                data.extend_from_slice(report.as_bytes());
                edns.options_mut()
                    .insert(EdnsOption::Unknown(EDE_OPTION, data));
            }
        }
        Some(reply)
    }
}

impl Datagram {
    /// A suffix representable in the feed grammar, derived from actual wire label boundaries.
    pub fn feed_name(&self) -> Option<String> {
        let (name, _, _) = self.single_question()?;
        let mut start = 0;
        for (index, label) in name.iter().enumerate() {
            if label != b"*"
                && !label
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'/'))
            {
                start = index + 1;
            }
        }
        let mut suffix = String::with_capacity(name.len());
        for label in name.iter().skip(start) {
            if !suffix.is_empty() {
                suffix.push('.');
            }
            suffix.push_str(str::from_utf8(label).ok()?);
        }
        (!suffix.is_empty() || name.is_root()).then_some(suffix)
    }
}
