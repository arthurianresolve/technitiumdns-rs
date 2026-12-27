//! DNS wire representation of synthesized blocking responses.

use std::net::{Ipv4Addr, Ipv6Addr};

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::opt::EdnsOption;
use hickory_proto::rr::rdata::{A, AAAA, NS, SOA, TXT};
use hickory_proto::rr::{Name, RData, Record, RecordType};

use super::{Datagram, ResponseCode, WireError};

pub(super) const EDE_OPTION: u16 = 15;
const EDE_BLOCKED: u16 = 15;

#[derive(Clone)]
pub struct BlockingSoa {
    data: SOA,
    ttl: u32,
}

pub enum BlockingMode {
    NxDomain,
    Addresses {
        ipv4: Vec<Ipv4Addr>,
        ipv6: Vec<Ipv6Addr>,
    },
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
        add_reports(&mut reply, reports);
        Some(reply)
    }

    pub fn advanced_reply(
        &self,
        query: &Datagram,
        rule_labels: usize,
        mode: &BlockingMode,
        recursion_available: bool,
        udp_limit: u16,
        report: Option<String>,
    ) -> Option<Datagram> {
        let (name, class, kind) = query.single_question()?;
        if kind == RecordType::TXT
            && let Some(report) = &report
        {
            let mut reply = self.reply(
                query,
                0,
                false,
                udp_limit,
                Some(std::slice::from_ref(report)),
            )?;
            reply.0.edns = None;
            return Some(reply);
        }
        let reports = report.as_ref().map(std::slice::from_ref);
        let BlockingMode::Addresses { ipv4, ipv6 } = mode else {
            return self.reply(
                query,
                rule_labels.saturating_sub(1),
                recursion_available,
                udp_limit,
                reports,
            );
        };
        let mut reply = query.reply(
            ResponseCode::NoError,
            recursion_available && report.is_none(),
            udp_limit,
        );
        reply.0.metadata.checking_disabled = false;
        let matched = name.trim_to(rule_labels).to_lowercase();
        let record = |owner: Name, data: RData| {
            let mut record = Record::from_rdata(owner, self.ttl, data);
            record.dns_class = class;
            record
        };
        match kind {
            RecordType::A => {
                for &ip in ipv4 {
                    reply.0.add_answer(record(name.clone(), RData::A(A(ip))));
                }
            }
            RecordType::AAAA => {
                for &ip in ipv6 {
                    reply
                        .0
                        .add_answer(record(name.clone(), RData::AAAA(AAAA(ip))));
                }
            }
            RecordType::NS if name.iter().count() == rule_labels => {
                reply
                    .0
                    .add_answer(record(matched, RData::NS(NS(self.data.mname.clone()))));
            }
            RecordType::SOA => {
                reply
                    .0
                    .add_answer(record(matched, RData::SOA(self.data.clone())));
            }
            _ => {
                reply
                    .0
                    .add_authority(record(matched, RData::SOA(self.data.clone())));
            }
        }
        add_reports(&mut reply, reports);
        Some(reply)
    }
}

fn add_reports(reply: &mut Datagram, reports: Option<&[String]>) {
    if let (Some(edns), Some(reports)) = (reply.0.edns.as_mut(), reports) {
        for report in reports {
            let mut data = EDE_BLOCKED.to_be_bytes().to_vec();
            data.extend_from_slice(report.as_bytes());
            edns.options_mut()
                .insert(EdnsOption::Unknown(EDE_OPTION, data));
        }
    }
}

fn policy_name(text: &str) -> Result<Name, WireError> {
    if text == "." {
        return Ok(Name::root());
    }
    let text = text.strip_suffix('.').unwrap_or(text);
    if text.len() > 253
        || text
            .split('.')
            .any(|label| label.is_empty() || !is_feed_label(label.as_bytes()))
    {
        return Err(WireError::InvalidMessage);
    }
    Name::from_labels(text.split('.').map(str::as_bytes)).map_err(|_| WireError::InvalidMessage)
}

impl Datagram {
    /// Build a recursive IN question for local policy evaluation. Accept only
    /// unambiguous ASCII labels, with an optional final dot. No lookup occurs.
    pub fn policy_question(
        text: &str,
        kind: RecordType,
        edns_payload: Option<u16>,
    ) -> Result<Self, WireError> {
        let mut packet = Message::new(0, MessageType::Query, OpCode::Query);
        packet.metadata.recursion_desired = true;
        packet.add_query(Query::query(policy_name(text)?, kind));
        if let Some(payload) = edns_payload {
            let mut edns = Edns::new();
            edns.set_max_payload(payload);
            packet.edns = Some(edns);
        }
        Ok(Self(packet))
    }

    /// Apply the serving path's CNAME question rules to a supplied target.
    pub fn policy_target(&self, text: &str, udp_limit: u16) -> Result<Self, WireError> {
        self.cname_policy_query(&policy_name(text)?, udp_limit)
            .ok_or(WireError::InvalidMessage)
    }

    /// Number of records synthesized before transport-specific truncation.
    pub fn answer_count(&self) -> usize {
        self.0.answers.len()
    }

    /// The targets in the leading CNAME records, in answer order.
    pub fn cname_targets(&self) -> impl Iterator<Item = &Name> {
        self.0.answers.iter().map_while(|record| {
            let RData::CNAME(target) = &record.data else {
                return None;
            };
            Some(&target.0)
        })
    }

    /// Build the internal policy question for an upstream CNAME target.
    pub fn cname_policy_query(&self, target: &Name, udp_limit: u16) -> Option<Self> {
        if !target.iter().all(is_feed_label) {
            return None;
        }
        let [question] = self.0.queries.as_slice() else {
            return None;
        };
        let mut question = question.clone();
        question.name = target.clone();
        let mut packet = Message::new(0, MessageType::Query, OpCode::Query);
        packet.metadata.recursion_desired = true;
        packet.add_query(question);
        let mut edns = Edns::new();
        edns.set_max_payload(udp_limit);
        packet.edns = Some(edns);
        Some(Self(packet))
    }

    /// Rebuild the client reply from a target's block with the preceding CNAME records.
    pub fn cname_block_reply(
        &self,
        resolved: &Self,
        prefix_len: usize,
        blocked: Self,
        udp_limit: u16,
    ) -> Self {
        let mut reply = self.reply(blocked.response_code(), true, udp_limit);
        reply.0.metadata.checking_disabled = false;
        reply.0.answers = resolved
            .0
            .answers
            .iter()
            .take(prefix_len)
            .cloned()
            .chain(blocked.0.answers)
            .collect();
        reply.0.authorities = blocked.0.authorities;
        reply.0.additionals = blocked.0.additionals;
        if reply.0.edns.is_some() && blocked.0.edns.is_some() {
            reply.0.edns = blocked.0.edns;
        }
        reply
    }

    /// Full Latin-1 presentation used by the reference for regex matching.
    pub fn policy_pattern_subject(&self) -> Option<String> {
        let (name, _, _) = self.single_question()?;
        let mut subject = String::with_capacity(name.len());
        for label in name.iter() {
            if !subject.is_empty() {
                subject.push('.');
            }
            subject.extend(
                label
                    .iter()
                    .copied()
                    .map(char::from)
                    .flat_map(char::to_lowercase),
            );
        }
        Some(subject)
    }

    /// A suffix representable in the feed grammar, derived from actual wire label boundaries.
    pub fn feed_name(&self) -> Option<String> {
        let (name, _, _) = self.single_question()?;
        let mut start = 0;
        for (index, label) in name.iter().enumerate() {
            if !is_feed_label(label) {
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

fn is_feed_label(label: &[u8]) -> bool {
    label == b"*"
        || label
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'/'))
}
