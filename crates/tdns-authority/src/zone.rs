//! An immutable, unsigned authority. The manifest is a complete replacement.
use std::collections::BTreeMap;
use std::io;

use hickory_proto::rr::rdata::{A, AAAA, CNAME, NS, NULL, PTR, SOA, TXT};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecoder, Restrict};
use serde::Deserialize;
use tdns_wire::datagram::{Datagram, ResponseCode};

use crate::SuffixIndex;

pub const MAX_BYTES: usize = 8 * 1024 * 1024;
const MAX_NAMES: usize = 65_536;
const MAX_ALIASES: usize = 16;
const SOA_TTL: u32 = 300;

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    generation: u64,
    zones: Vec<ZoneInput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ZoneInput {
    origin: String,
    serial: u32,
    primary: String,
    catalogue: Option<String>,
    records: Vec<Binding>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    value: String,
    ttl: u32,
}

fn absolute(text: &str) -> io::Result<Name> {
    let name = Name::from_ascii(text).map_err(|_| invalid("invalid DNS name"))?;
    if !name.is_fqdn() || text.is_empty() || !text.is_ascii() {
        return Err(invalid("expected an absolute ASCII DNS name"));
    }
    Ok(name.to_lowercase())
}

fn hex(value: &str) -> io::Result<Vec<u8>> {
    if value.len() > 8192
        || !value.len().is_multiple_of(2)
        || !value.bytes().all(|c| c.is_ascii_hexdigit())
    {
        return Err(invalid("expected up to 4096 hexadecimal octets"));
    }
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).map_err(|_| invalid("invalid hex")))
        .collect()
}

// RFC 4034 presentation, limited to SHA-256 and SHA-384 digests. Decode via
// the same codec as wire input, including in builds without DNSSEC features.
fn ds(value: &str) -> io::Result<RData> {
    let bad = || invalid("invalid delegation signer record");
    let mut fields = value.split_ascii_whitespace();
    let tag = fields
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(bad)?;
    let algorithm = fields
        .next()
        .and_then(|s| s.parse::<u8>().ok())
        .ok_or_else(bad)?;
    let digest = fields
        .next()
        .and_then(|s| s.parse::<u8>().ok())
        .ok_or_else(bad)?;
    let data = hex(&fields.collect::<String>())?;
    if matches!(algorithm, 0 | 255) || !matches!((digest, data.len()), (2, 32) | (4, 48)) {
        return Err(bad());
    }
    let mut wire = tag.to_be_bytes().to_vec();
    wire.extend([algorithm, digest]);
    wire.extend(data);
    RData::read(
        &mut BinDecoder::new(&wire),
        RecordType::DS,
        Restrict::new(wire.len() as u16),
    )
    .map_err(|_| bad())
}

fn opaque(kind: &str, value: &str) -> io::Result<RData> {
    let code = match kind {
        "DELEG" => 61440,
        "DELEGPARAM" => 54,
        _ => kind
            .strip_prefix("TYPE")
            .and_then(|n| n.parse::<u16>().ok())
            .ok_or_else(|| invalid("unsupported record type"))?,
    };
    let code = match RecordType::from(code) {
        RecordType::Unknown(0 | 128 | 249..=255 | 65280..=65284 | 65535) => {
            return Err(invalid("reserved record type"));
        }
        unknown @ RecordType::Unknown(_) => unknown,
        _ => return Err(invalid("expected an unknown record type")),
    };
    let bytes = hex(value)?;
    let rdata = if bytes.is_empty() {
        NULL::new()
    } else {
        NULL::with(bytes)
    };
    Ok(RData::Unknown { code, rdata })
}

impl Binding {
    fn record(self) -> io::Result<Record> {
        if self.ttl > i32::MAX as u32 {
            return Err(invalid("TTL exceeds 31 bits"));
        }
        let name = absolute(&self.name)?;
        let value = self.value.as_str();
        let data = match self.kind.as_str() {
            "A" => RData::A(A(value
                .parse()
                .map_err(|_| invalid("invalid IPv4 address"))?)),
            "AAAA" => RData::AAAA(AAAA(
                value.parse().map_err(|_| invalid("invalid IPv6 address"))?,
            )),
            "CNAME" => RData::CNAME(CNAME(absolute(value)?)),
            "PTR" => RData::PTR(PTR(absolute(value)?)),
            "DS" => ds(value)?,
            "NS" if !name.is_wildcard() => {
                let target = absolute(value)?;
                if target.is_root() || target.is_wildcard() {
                    return Err(invalid("invalid NS target"));
                }
                RData::NS(NS(target))
            }
            "TXT" => RData::TXT(
                TXT::try_new(std::iter::once(value.as_bytes()))
                    .map_err(|_| invalid("TXT exceeds one character string"))?,
            ),
            other => opaque(other, value)?,
        };
        Ok(Record::from_rdata(name, self.ttl, data))
    }
}

#[derive(Default, Debug)]
pub struct Snapshot {
    generation: u64,
    index: SuffixIndex<Name>,
    zones: BTreeMap<Name, Zone>,
}

#[derive(Debug)]
struct Zone {
    catalogue: Option<Name>,
    serial: u32,
    soa: Record,
    // Empty vectors are empty nonterminals. They participate in wildcard selection.
    owners: BTreeMap<Name, Vec<Record>>,
}

impl Snapshot {
    pub fn parse(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() > MAX_BYTES {
            return Err(invalid("oversized authority manifest"));
        }
        let manifest: Manifest =
            serde_json::from_slice(bytes).map_err(|_| invalid("invalid authority manifest"))?;
        if manifest.generation == 0 || manifest.zones.len() > 4096 {
            return Err(invalid("invalid generation or zone count"));
        }
        let mut snapshot = Self {
            generation: manifest.generation,
            ..Self::default()
        };
        let mut remaining = MAX_NAMES;
        for input in manifest.zones {
            let origin = absolute(&input.origin)?;
            if origin.is_wildcard() || snapshot.zones.contains_key(&origin) {
                return Err(invalid("duplicate or wildcard zone"));
            }
            let zone = Zone::build(&origin, input, &mut remaining)?;
            snapshot
                .index
                .insert(&origin.iter().collect::<Vec<_>>(), origin.clone())
                .map_err(|_| invalid("invalid zone labels"))?;
            snapshot.zones.insert(origin, zone);
        }
        Ok(snapshot)
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn validate_successor(&self, proposed: &Self) -> io::Result<()> {
        if proposed.generation <= self.generation {
            return Err(invalid("authority generation must increase"));
        }
        for (origin, new) in &proposed.zones {
            let Some(old) = self.zones.get(origin) else {
                continue;
            };
            if old.catalogue != new.catalogue {
                return Err(invalid("zone owner changed"));
            }
            // RFC 1982. Same-serial carry-over includes TTL, which Record::eq ignores.
            let delta = new.serial.wrapping_sub(old.serial);
            if delta >= 1 << 31 || (delta == 0 && !old.same_records(new)) {
                return Err(invalid("zone serial must advance"));
            }
        }
        Ok(())
    }

    fn find(&self, name: &Name) -> Option<(&Name, &Zone)> {
        let (_, origin) = self
            .index
            .longest_match(&name.iter().collect::<Vec<_>>())
            .ok()??;
        self.zones.get_key_value(origin)
    }

    fn authority(&self, name: &Name, kind: RecordType) -> Option<(&Name, &Zone)> {
        let (mut origin, mut zone) = self.find(name)?;
        // The parent owns DS at a child delegation, even when both zones are served.
        if kind == RecordType::DS
            && name == origin
            && !name.is_root()
            && let Some(parent) = self.find(&name.base_name())
        {
            (origin, zone) = parent;
        }
        Some((origin, zone))
    }
}

impl Zone {
    fn build(origin: &Name, input: ZoneInput, remaining: &mut usize) -> io::Result<Self> {
        let primary = absolute(&input.primary)?;
        let catalogue = input.catalogue.as_deref().map(absolute).transpose()?;
        if primary.is_wildcard()
            || primary.is_root()
            || catalogue.as_ref().is_some_and(Name::is_wildcard)
        {
            return Err(invalid("invalid primary or catalogue"));
        }
        let mailbox = Name::from_ascii("hostmaster")
            .and_then(|n| n.append_domain(origin))
            .map_err(|_| invalid("invalid SOA mailbox"))?;
        let soa = Record::from_rdata(
            origin.clone(),
            SOA_TTL,
            RData::SOA(SOA::new(
                primary.clone(),
                mailbox,
                input.serial,
                14400,
                3600,
                604800,
                SOA_TTL,
            )),
        );
        let ns = Record::from_rdata(origin.clone(), SOA_TTL, RData::NS(NS(primary)));
        let mut owners = BTreeMap::from([(origin.clone(), vec![soa.clone(), ns])]);
        *remaining = remaining
            .checked_sub(1)
            .ok_or_else(|| invalid("too many owner names"))?;
        for binding in input.records {
            let record = binding.record()?;
            if !origin.zone_of(&record.name) {
                return Err(invalid("owner outside zone"));
            }
            let mut cursor = record.name.clone();
            while !owners.contains_key(&cursor) {
                *remaining = remaining
                    .checked_sub(1)
                    .ok_or_else(|| invalid("too many owner names"))?;
                owners.insert(cursor.clone(), Vec::new());
                cursor = cursor.base_name();
            }
            let records = owners.get_mut(&record.name).expect("owner inserted above");
            let ty = record.record_type();
            if records.len() >= 64
                || records.iter().any(|r| {
                    ty == RecordType::CNAME
                        || r.record_type() == RecordType::CNAME
                        || (r.record_type() == ty && (r.ttl != record.ttl || r.data == record.data))
                })
            {
                return Err(invalid("oversized, inconsistent or duplicate RRset"));
            }
            records.push(record);
        }
        // Leave space for a full alias chain, a negative SOA and EDNS, including
        // when an ANY query synthesises a long owner from a short wildcard.
        for (owner, records) in &owners {
            let at_cut =
                owner != origin && records.iter().any(|r| r.record_type() == RecordType::NS);
            if !at_cut && records.iter().any(|r| r.record_type() == RecordType::DS) {
                return Err(invalid("DS requires a child NS delegation"));
            }
            if at_cut {
                // Worst-case uncompressed referral including all in-domain glue.
                let mut referral = 0;
                for record in records {
                    if let RData::NS(NS(target)) = &record.data {
                        referral += 530;
                        if owner.zone_of(target)
                            && let Some(addresses) = owners.get(target)
                        {
                            referral += 286
                                * addresses
                                    .iter()
                                    .filter(|r| {
                                        matches!(r.record_type(), RecordType::A | RecordType::AAAA)
                                    })
                                    .count();
                        }
                    }
                }
                if referral > 50_000 {
                    return Err(invalid("referral exceeds size budget"));
                }
            }
            let size: usize = records
                .iter()
                .map(|r| {
                    270 + match &r.data {
                        RData::Unknown { rdata, .. } => rdata.anything.len(),
                        RData::SOA(_) => 540,
                        _ => 256,
                    }
                })
                .sum();
            if size > 40_000 {
                return Err(invalid("owner reply exceeds size budget"));
            }
        }
        Ok(Self {
            catalogue,
            serial: input.serial,
            soa,
            owners,
        })
    }

    fn same_records(&self, other: &Self) -> bool {
        self.owners == other.owners
            && self
                .owners
                .values()
                .flatten()
                .zip(other.owners.values().flatten())
                .all(|(a, b)| a.ttl == b.ttl)
    }

    fn delegation(&self, origin: &Name, name: &Name) -> Option<&[Record]> {
        // The first cut below the apex hides any nested NS data in the parent.
        for depth in origin.iter().count() + 1..=name.iter().count() {
            let records = self.owners.get(&name.trim_to(depth))?;
            if records.iter().any(|r| r.record_type() == RecordType::NS) {
                return Some(records);
            }
        }
        None
    }

    fn records(&self, name: &Name) -> Option<&[Record]> {
        if let Some(exact) = self.owners.get(name) {
            return Some(exact);
        }
        let mut cursor = name.clone();
        while !cursor.is_root() {
            let parent = cursor.base_name();
            if self.owners.contains_key(&parent) {
                return self.owners.get(&cursor.into_wildcard()).map(Vec::as_slice);
            }
            cursor = parent;
        }
        None
    }
}

impl Snapshot {
    /// Each alias follows the most specific zone in the same pinned generation.
    /// No resolver work is scheduled for an incomplete external target.
    pub fn answer(&self, request: &Datagram) -> Option<Datagram> {
        let (name, DNSClass::IN, kind) = request.single_question()? else {
            return None;
        };
        let (origin, zone) = self.authority(name, kind)?;
        Some(self.respond(request, kind, name, origin, zone))
    }
    fn respond<'a>(
        &'a self,
        request: &Datagram,
        kind: RecordType,
        name: &Name,
        mut origin: &'a Name,
        mut zone: &'a Zone,
    ) -> Datagram {
        let mut answers = Vec::new();
        let mut current = name.clone();
        let reply = |status| request.reply(status, false, 1232);
        for _ in 0..=MAX_ALIASES {
            if let Some(cut) = zone.delegation(origin, &current)
                && !(kind == RecordType::DS && current == cut[0].name)
            {
                let mut servers = Vec::new();
                let mut glue = Vec::new();
                for record in cut {
                    let RData::NS(NS(target)) = &record.data else {
                        continue;
                    };
                    servers.push(record.clone());
                    if record.name.zone_of(target)
                        && let Some(addresses) = zone.owners.get(target)
                    {
                        glue.extend(
                            addresses
                                .iter()
                                .filter(|r| {
                                    matches!(r.record_type(), RecordType::A | RecordType::AAAA)
                                })
                                .cloned(),
                        );
                    }
                }
                return reply(ResponseCode::NoError).with_zone_records(
                    !answers.is_empty(),
                    answers,
                    servers,
                    glue,
                );
            }
            let Some(records) = zone.records(&current) else {
                return reply(ResponseCode::NXDomain).with_zone_records(
                    true,
                    answers,
                    vec![zone.soa.clone()],
                    vec![],
                );
            };
            let mut alias = None;
            let before = answers.len();
            for record in records {
                if let RData::CNAME(CNAME(target)) = &record.data
                    && !matches!(kind, RecordType::CNAME | RecordType::ANY)
                {
                    alias = Some(target);
                } else if kind != RecordType::ANY && kind != record.record_type() {
                    continue;
                }
                let mut answer = record.clone();
                answer.name = current.clone();
                answers.push(answer);
            }
            if let Some(target) = alias
                && let Some(next) = self.authority(target, kind)
            {
                (origin, zone) = next;
                current = target.clone();
                continue;
            }
            let authority = if answers.len() == before {
                vec![zone.soa.clone()]
            } else {
                vec![]
            };
            return reply(ResponseCode::NoError).with_zone_records(
                true,
                answers,
                authority,
                vec![],
            );
        }
        reply(ResponseCode::ServFail)
    }
}
