//! An immutable, unsigned authority. The manifest is a complete replacement.
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use hickory_proto::rr::rdata::{A, AAAA, CNAME, NS, NULL, PTR, SOA, TXT};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecoder, Restrict};
use ipnet::IpNet;
use serde::Deserialize;
use tdns_wire::datagram::{Datagram, ResponseCode};

use crate::SuffixIndex;

pub const MAX_BYTES: usize = 8 * 1024 * 1024;
const MAX_NAMES: usize = 65_536;
// Bound the cross-product inspected while rejecting ambiguous routing selectors.
const MAX_VIEW_SELECTOR_PAIRS: usize = 65_536;
const MAX_ALIASES: usize = 16;
const SOA_TTL: u32 = 300;
// Worst-case uncompressed sizes, with space outside this budget for aliases and EDNS.
const NS_BUDGET: usize = 50_000;
const NS_BYTES: usize = 530;
const ADDRESS_BYTES: usize = 286;

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    #[serde(default)]
    locally_served_zones: bool,
    generation: u64,
    zones: Vec<ZoneInput>,
    #[serde(default)]
    views: Vec<ViewInput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ViewInput {
    name: String,
    clients: Vec<String>,
    #[serde(default)]
    destinations: Vec<String>,
    #[serde(default)]
    locally_served_zones: bool,
    zones: Vec<ZoneInput>,
}

#[derive(Debug)]
struct View {
    name: String,
    clients: Vec<IpNet>,
    destinations: Vec<IpNet>,
    snapshot: Snapshot,
}

impl View {
    /// Return the best matching destination/client prefix pair for this view.
    fn specificity(&self, client: IpAddr, destination: IpAddr) -> Option<(u8, u8)> {
        let client_prefix = self
            .clients
            .iter()
            .filter(|network| network.contains(&client))
            .map(IpNet::prefix_len)
            .max()?;
        let destination_prefix = if self.destinations.is_empty() {
            // An omitted destination selector applies to both address families.
            0
        } else if destination.is_unspecified() {
            // Some transports or platforms cannot report a wildcard listener's
            // packet destination. Never let an explicit /0 claim that unknown.
            return None;
        } else {
            self.destinations
                .iter()
                .filter(|network| network.contains(&destination))
                .map(IpNet::prefix_len)
                .max()?
        };
        Some((destination_prefix, client_prefix))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ZoneInput {
    origin: String,
    serial: u32,
    primary: Option<String>,
    forwarder: Option<String>,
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
    locally_served_zones: bool,
    generation: u64,
    index: SuffixIndex<Name>,
    zones: BTreeMap<Name, Zone>,
    views: Vec<View>,
}

/// Routing metadata from the same immutable parent as the public referral.
/// Only NS targets inside the child cut contribute addresses. DS stays local.
#[derive(Debug)]
pub struct Delegation {
    pub zone: Name,
    pub addresses: Vec<std::net::IpAddr>,
    pub signers: Vec<Record>,
    pub generation: u64,
}

/// One decision against a single manifest. A native route is private to the
/// dispatcher and never becomes a record in the response.
#[derive(Debug)]
pub enum LookupResult {
    Answer(Datagram),
    /// A delegation with no local answer. Keep it distinct for recursion policy.
    Referral(Datagram, Box<Delegation>),
    /// An explicit policy route can override this built-in zone. A catch-all cannot.
    Special(Datagram),
    Forward(Arc<str>),
    Miss,
}

impl LookupResult {
    pub fn into_answer(self) -> Option<Datagram> {
        match self {
            Self::Answer(answer) | Self::Referral(answer, _) | Self::Special(answer) => {
                Some(answer)
            }
            _ => None,
        }
    }
}

#[derive(Debug, PartialEq)]
enum Source {
    Primary(Box<Record>),
    Forward(Arc<str>),
}

#[derive(Debug)]
struct Zone {
    catalogue: Option<Name>,
    serial: u32,
    source: Source,
    // Empty vectors are empty nonterminals. They participate in wildcard selection.
    owners: BTreeMap<Name, Vec<Record>>,
}

impl Snapshot {
    pub(crate) fn diff(&self, next: &Self) -> (Vec<crate::ZoneChange>, (bool, bool)) {
        let version = |zone: &Zone| crate::ZoneVersion {
            serial: zone.serial,
            catalogue: zone.catalogue.as_ref().map(Name::to_ascii),
            source: match &zone.source {
                Source::Primary(_) => "primary".to_owned(),
                Source::Forward(name) => format!("forwarder {name}"),
            },
        };
        let mut changes = Vec::new();
        for (origin, old) in &self.zones {
            let new = next.zones.get(origin);
            if new.is_some_and(|zone| {
                old.catalogue == zone.catalogue
                    && old.serial == zone.serial
                    && old.same_records(zone)
            }) {
                continue;
            }
            let rrsets = rrset_changes(Some(old), new);
            changes.push(crate::ZoneChange {
                view: None,
                origin: origin.to_ascii(),
                before: Some(version(old)),
                after: new.map(version),
                rrsets,
            });
        }
        for (origin, new) in &next.zones {
            if !self.zones.contains_key(origin) {
                changes.push(crate::ZoneChange {
                    view: None,
                    origin: origin.to_ascii(),
                    before: None,
                    after: Some(version(new)),
                    rrsets: rrset_changes(None, Some(new)),
                });
            }
        }
        // Views form complete namespaces. A view's removal includes every zone.
        for name in self
            .views
            .iter()
            .chain(&next.views)
            .map(|view| &view.name)
            .collect::<BTreeSet<_>>()
        {
            let empty = Snapshot::default();
            let old = self
                .views
                .iter()
                .find(|view| &view.name == name)
                .map_or(&empty, |view| &view.snapshot);
            let new = next
                .views
                .iter()
                .find(|view| &view.name == name)
                .map_or(&empty, |view| &view.snapshot);
            let (mut diff, _) = old.diff(new);
            for change in &mut diff {
                change.view = Some(name.clone());
            }
            changes.extend(diff);
        }
        let local = (self.locally_served_zones, next.locally_served_zones);
        (changes, local)
    }

    /// Parse manifest; successor and forwarder-availability checks separate.
    pub fn parse(bytes: &[u8]) -> io::Result<Self> {
        Self::parse_checked(bytes, &|| Ok(()))
    }

    pub(crate) fn parse_checked(
        bytes: &[u8],
        check: &impl Fn() -> io::Result<()>,
    ) -> io::Result<Self> {
        check()?;
        if bytes.len() > MAX_BYTES {
            return Err(invalid("oversized authority manifest"));
        }
        let manifest: Manifest =
            serde_json::from_slice(bytes).map_err(|_| invalid("invalid authority manifest"))?;
        if manifest.generation == 0
            || manifest.views.len() > 128
            || manifest.zones.len()
                + manifest
                    .views
                    .iter()
                    .map(|view| view.zones.len())
                    .sum::<usize>()
                > 4096
        {
            return Err(invalid("invalid generation or zone count"));
        }
        let mut remaining = MAX_NAMES;
        let mut snapshot = Self::build(
            manifest.generation,
            manifest.locally_served_zones,
            manifest.zones,
            &mut remaining,
            check,
        )?;
        let mut names = BTreeSet::new();
        let mut selectors = BTreeSet::new();
        let mut clients = 0usize;
        let mut destinations = 0usize;
        let mut selector_pairs = 0usize;
        let every_destination = [
            IpNet::V4(
                ipnet::Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 0)
                    .expect("an IPv4 default network is valid"),
            ),
            IpNet::V6(
                ipnet::Ipv6Net::new(Ipv6Addr::UNSPECIFIED, 0)
                    .expect("an IPv6 default network is valid"),
            ),
        ];
        for view in manifest.views {
            check()?;
            clients += view.clients.len();
            destinations += view.destinations.len();
            if view.name.is_empty()
                || view.name.len() > 64
                || !view
                    .name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
                || !names.insert(view.name.clone())
                || view.clients.is_empty()
                || clients > 1024
                || destinations > 1024
            {
                return Err(invalid("invalid authority view identity or selector count"));
            }
            let view_clients = view
                .clients
                .iter()
                .map(|text| {
                    text.parse::<IpNet>()
                        .map_err(|_| invalid("invalid authority view network"))
                })
                .collect::<io::Result<Vec<_>>>()?;
            if view_clients
                .iter()
                .any(|net| net.addr() != net.network() || net.addr() != net.addr().to_canonical())
            {
                return Err(invalid("noncanonical authority view client network"));
            }
            let view_destinations = view
                .destinations
                .iter()
                .map(|text| {
                    text.parse::<IpNet>()
                        .map_err(|_| invalid("invalid authority view destination network"))
                })
                .collect::<io::Result<Vec<_>>>()?;
            let mut unique_destinations = BTreeSet::new();
            if view_destinations.iter().any(|net| {
                net.addr() != net.network()
                    || net.addr() != net.addr().to_canonical()
                    || !unique_destinations.insert(*net)
            }) {
                return Err(invalid(
                    "noncanonical or duplicate authority view destination network",
                ));
            }
            let destination_candidates = if view_destinations.is_empty() {
                every_destination.as_slice()
            } else {
                view_destinations.as_slice()
            };
            selector_pairs = selector_pairs
                .checked_add(
                    view_clients
                        .len()
                        .saturating_mul(destination_candidates.len()),
                )
                .ok_or_else(|| invalid("authority view selector count overflow"))?;
            if selector_pairs > MAX_VIEW_SELECTOR_PAIRS {
                return Err(invalid("authority view selector count exceeds limit"));
            }
            // Equal client and destination prefixes that overlap would make the
            // selected namespace depend on manifest order. Reject that ambiguity
            // before a snapshot can be published.
            for client in &view_clients {
                for destination in destination_candidates {
                    if !selectors.insert((*destination, *client)) {
                        return Err(invalid("ambiguous authority view selector"));
                    }
                }
            }
            let child = Self::build(
                manifest.generation,
                view.locally_served_zones,
                view.zones,
                &mut remaining,
                check,
            )?;
            snapshot.views.push(View {
                name: view.name,
                clients: view_clients,
                destinations: view_destinations,
                snapshot: child,
            });
        }
        Ok(snapshot)
    }

    fn build(
        generation: u64,
        locally_served_zones: bool,
        zones: Vec<ZoneInput>,
        remaining: &mut usize,
        check: &impl Fn() -> io::Result<()>,
    ) -> io::Result<Self> {
        let mut snapshot = Self {
            generation,
            locally_served_zones,
            ..Self::default()
        };
        for input in zones {
            check()?;
            let origin = absolute(&input.origin)?;
            if origin.is_wildcard() || snapshot.zones.contains_key(&origin) {
                return Err(invalid("duplicate or wildcard zone"));
            }
            let zone = Zone::build(&origin, input, remaining, check)?;
            snapshot
                .index
                .insert(&origin.iter().collect::<Vec<_>>(), origin.clone())
                .map_err(|_| invalid("invalid zone labels"))?;
            snapshot.zones.insert(origin, zone);
        }
        // Catalogue identifiers refer to a separate zone role. Resolve them
        // after indexing every origin so the result cannot depend on input order.
        for zone in snapshot.zones.values() {
            if let Some(owner) = &zone.catalogue {
                check()?;
                if snapshot.zones.contains_key(owner) {
                    return Err(invalid("catalogue name conflicts with a served zone"));
                }
            }
        }
        Ok(snapshot)
    }

    /// Validate route availability against the immutable resolver configuration
    /// before making a candidate visible, including on recovery.
    pub fn check_forwarders(&self, available: impl Fn(&str) -> bool) -> io::Result<()> {
        self.check_routes(&available)
    }

    fn check_routes(&self, available: &impl Fn(&str) -> bool) -> io::Result<()> {
        for view in &self.views {
            view.snapshot.check_routes(available)?;
        }
        for zone in self.zones.values() {
            if let Source::Forward(name) = &zone.source
                && !available(name)
            {
                return Err(invalid(
                    "forwarder unavailable in one or more resolver views",
                ));
            }
        }
        Ok(())
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub(crate) fn view_configuration(&self, name: &str) -> Option<crate::ViewConfiguration> {
        self.views
            .iter()
            .find(|view| view.name == name)
            .map(|view| crate::ViewConfiguration {
                clients: view.clients.iter().map(ToString::to_string).collect(),
                destinations: view.destinations.iter().map(ToString::to_string).collect(),
                locally_served_zones: view.snapshot.locally_served_zones,
            })
    }

    /// Select a view by client prefix when no destination is available.
    ///
    /// Destination-scoped views do not participate. Daemon request handling should
    /// use [`Self::for_ingress`] so both selectors are considered.
    pub fn for_client(&self, client: IpAddr) -> &Self {
        let client = client.to_canonical();
        self.views
            .iter()
            .filter(|view| view.destinations.is_empty())
            .flat_map(|view| view.clients.iter().map(move |net| (net, view)))
            .filter(|(net, _)| net.contains(&client))
            .max_by_key(|(net, _)| net.prefix_len())
            .map_or(self, |(_, view)| &view.snapshot)
    }

    /// Select a namespace by destination prefix first and client prefix second.
    ///
    /// A view without a destination list applies to every local address. At each
    /// selector dimension the longest matching prefix wins. Equal routing
    /// selectors across views are rejected while parsing, so selection is
    /// independent of manifest order. An unspecified destination is treated as
    /// unknown and cannot match a destination-scoped view. If no view matches,
    /// this returns the default namespace; a matched view never falls back to
    /// default authority.
    pub fn for_ingress(&self, client: IpAddr, destination: IpAddr) -> &Self {
        let client = client.to_canonical();
        let destination = destination.to_canonical();
        self.views
            .iter()
            .filter_map(|view| {
                view.specificity(client, destination)
                    .map(|specificity| (specificity, view))
            })
            .max_by_key(|(specificity, _)| *specificity)
            .map_or(self, |(_, view)| &view.snapshot)
    }

    /// Iterate over the names of configured non-default authority views.
    ///
    /// The default namespace is not included.
    pub fn view_names(&self) -> impl Iterator<Item = &str> {
        self.views.iter().map(|view| view.name.as_str())
    }

    /// Return the client-prefix selectors for a configured view.
    ///
    /// This does not include destination selectors. Returns `None` when `name`
    /// does not identify a configured view.
    pub fn view_clients(&self, name: &str) -> Option<&[IpNet]> {
        self.views
            .iter()
            .find(|view| view.name == name)
            .map(|view| view.clients.as_slice())
    }

    pub fn validate_successor(&self, proposed: &Self) -> io::Result<()> {
        self.validate_successor_checked(proposed, &|| Ok(()))
    }

    pub(crate) fn validate_successor_checked(
        &self,
        proposed: &Self,
        check: &impl Fn() -> io::Result<()>,
    ) -> io::Result<()> {
        check()?;
        if proposed.generation <= self.generation {
            return Err(invalid("authority generation must increase"));
        }
        for (origin, new) in &proposed.zones {
            check()?;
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
        for view in &proposed.views {
            if let Some(previous) = self.views.iter().find(|old| old.name == view.name) {
                previous
                    .snapshot
                    .validate_successor_checked(&view.snapshot, check)?;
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
        let (origin, zone) = self.find(name)?;
        // A child cannot assert either the presence or absence of its own DS.
        if kind == RecordType::DS && name == origin && !name.is_root() {
            let (parent, zone) = self.find(&name.base_name())?;
            let cut = zone.delegation(parent, name)?;
            return (cut[0].name == *name).then_some((parent, zone));
        }
        Some((origin, zone))
    }
}

fn rrset_changes(before: Option<&Zone>, after: Option<&Zone>) -> Vec<crate::RrsetChange> {
    fn collect(zone: &Zone) -> BTreeMap<(String, String), BTreeSet<String>> {
        let mut rrsets = BTreeMap::new();
        for record in zone.owners.values().flatten() {
            rrsets
                .entry((record.name.to_ascii(), record.record_type().to_string()))
                .or_insert_with(BTreeSet::new)
                .insert(format!("TTL {} {}", record.ttl, record.data));
        }
        rrsets
    }

    let before = before.map(collect).unwrap_or_default();
    let after = after.map(collect).unwrap_or_default();
    before
        .keys()
        .chain(after.keys())
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter_map(|key| {
            let old = before.get(&key).cloned().unwrap_or_default();
            let new = after.get(&key).cloned().unwrap_or_default();
            (old != new).then(|| crate::RrsetChange {
                name: key.0.clone(),
                record_type: key.1.clone(),
                before: old.into_iter().collect(),
                after: new.into_iter().collect(),
            })
        })
        .collect()
}

/// Route names are opaque configuration identifiers, case-sensitive and
/// distinct from DNS names or upstream addresses.
pub fn valid_forwarder_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
}

impl Zone {
    fn negative(
        &self,
        request: &Datagram,
        status: ResponseCode,
        answers: Vec<Record>,
    ) -> LookupResult {
        match &self.source {
            Source::Primary(soa) => {
                LookupResult::Answer(request.reply(status, false, 1232).with_zone_records(
                    true,
                    answers,
                    vec![(**soa).clone()],
                    vec![],
                ))
            }
            Source::Forward(name) if answers.is_empty() => LookupResult::Forward(Arc::clone(name)),
            // A local alias was already found. Do not send the original
            // question upstream or label a remote target NXDOMAIN.
            Source::Forward(_) => LookupResult::Answer(
                request
                    .reply(ResponseCode::NoError, false, 1232)
                    .with_zone_records(true, answers, vec![], vec![]),
            ),
        }
    }

    fn build(
        origin: &Name,
        input: ZoneInput,
        remaining: &mut usize,
        check: &impl Fn() -> io::Result<()>,
    ) -> io::Result<Self> {
        let catalogue = input.catalogue.as_deref().map(absolute).transpose()?;
        if catalogue
            .as_ref()
            .is_some_and(|c| c.is_wildcard() || c.is_root())
        {
            return Err(invalid("invalid catalogue name"));
        }
        let (source, apex) = match (input.primary, input.forwarder) {
            (Some(primary), None) => {
                let primary = absolute(&primary)?;
                if primary.is_wildcard() || primary.is_root() {
                    return Err(invalid("invalid primary name"));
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
                (Source::Primary(Box::new(soa.clone())), vec![soa, ns])
            }
            (None, Some(name)) if valid_forwarder_name(&name) => {
                (Source::Forward(Arc::from(name)), vec![])
            }
            _ => {
                return Err(invalid(
                    "zone requires exactly one primary or named forwarder",
                ));
            }
        };
        let mut owners = BTreeMap::from([(origin.clone(), apex)]);
        *remaining = remaining
            .checked_sub(1)
            .ok_or_else(|| invalid("too many owner names"))?;
        for binding in input.records {
            check()?;
            let record = binding.record()?;
            if record.name == *origin
                && record.record_type() == RecordType::NS
                && matches!(source, Source::Forward(_))
            {
                return Err(invalid("apex NS conflicts with native forwarder"));
            }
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
            check()?;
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
                        referral += NS_BYTES;
                        if owner.zone_of(target)
                            && let Some(addresses) = owners.get(target)
                        {
                            referral += ADDRESS_BYTES
                                * addresses
                                    .iter()
                                    .filter(|r| {
                                        matches!(r.record_type(), RecordType::A | RecordType::AAAA)
                                    })
                                    .count();
                        }
                    }
                }
                if referral > NS_BUDGET {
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
            source,
            owners,
        })
    }

    fn same_records(&self, other: &Self) -> bool {
        self.source == other.source
            && self.owners == other.owners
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
    /// Look up optional NS address data in the same generation. Parent glue
    /// below a cut is not authoritative. Never split an address RRset.
    fn ns_addresses(&self, servers: &[Record]) -> Vec<Record> {
        let mut remaining = NS_BUDGET - servers.len() * NS_BYTES;
        let mut additional = Vec::new();
        for server in servers {
            let RData::NS(NS(target)) = &server.data else {
                continue;
            };
            let Some((origin, zone)) = self.find(target) else {
                continue;
            };
            if zone.delegation(origin, target).is_some() {
                continue;
            }
            let Some(records) = zone.records(target) else {
                continue;
            };
            for kind in [RecordType::A, RecordType::AAAA] {
                let addresses = records.iter().filter(|r| r.record_type() == kind);
                let bytes = addresses.clone().count() * ADDRESS_BYTES;
                if bytes <= remaining {
                    remaining -= bytes;
                    additional.extend(addresses.cloned().map(|mut record| {
                        // Wildcard synthesis uses the NS target as the owner.
                        record.name = target.clone();
                        record
                    }));
                }
            }
        }
        additional
    }

    /// Local responses only. Dispatchers should use lookup to distinguish an
    /// ordinary miss from a named route.
    pub fn answer(&self, request: &Datagram) -> Option<Datagram> {
        self.lookup(request, false).into_answer()
    }

    /// Each alias follows the most specific zone in the same pinned generation.
    pub fn lookup(&self, request: &Datagram, recursion_available: bool) -> LookupResult {
        let Some((name, DNSClass::IN, kind)) = request.single_question() else {
            return LookupResult::Miss;
        };
        let selected = self.authority(name, kind);
        if self.locally_served_zones
            && recursion_available
            && request.recursion_desired()
            && selected.is_none_or(|(origin, _)| origin.is_root())
            && let Some(local) = crate::special::answer(request, name, kind)
        {
            return LookupResult::Special(local);
        }
        let Some((origin, zone)) = selected else {
            return LookupResult::Miss;
        };
        self.respond(request, kind, name, origin, zone)
    }

    fn respond<'a>(
        &'a self,
        request: &Datagram,
        kind: RecordType,
        name: &Name,
        mut origin: &'a Name,
        mut zone: &'a Zone,
    ) -> LookupResult {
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
                let response = reply(ResponseCode::NoError);
                if !answers.is_empty() {
                    return LookupResult::Answer(
                        response.with_zone_records(true, answers, servers, glue),
                    );
                }
                let delegation = Delegation {
                    zone: cut[0].name.clone(),
                    addresses: glue.iter().filter_map(|r| r.data.ip_addr()).collect(),
                    signers: cut
                        .iter()
                        .filter(|r| r.record_type() == RecordType::DS)
                        .cloned()
                        .collect(),
                    generation: self.generation,
                };
                return LookupResult::Referral(
                    response.with_zone_records(false, answers, servers, glue),
                    Box::new(delegation),
                );
            }
            let Some(records) = zone.records(&current) else {
                return zone.negative(request, ResponseCode::NXDomain, answers);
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
            if answers.len() == before {
                return zone.negative(request, ResponseCode::NoError, answers);
            }
            let additional = if kind == RecordType::NS {
                self.ns_addresses(&answers[before..])
            } else {
                vec![]
            };
            return LookupResult::Answer(reply(ResponseCode::NoError).with_zone_records(
                true,
                answers,
                vec![],
                additional,
            ));
        }
        LookupResult::Answer(reply(ResponseCode::ServFail))
    }
}
