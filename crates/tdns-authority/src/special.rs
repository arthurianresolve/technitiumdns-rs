//! Built-in special zones at Technitium v15 defaults. Dispatch decides whether
//! local service is enabled and how it interacts with explicit authority.
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

use hickory_proto::rr::{
    Name, RData, Record, RecordType,
    rdata::{A, AAAA, NS, PTR, SOA},
};
use tdns_wire::datagram::{Datagram, ResponseCode};

use crate::SuffixIndex;

const RECORD_TTL: u32 = 3600;
const NS_TTL: u32 = 14400;
const SOA_TTL: u32 = 900;
const ABSENT: [&str; 4] = ["test.", "invalid.", "local.", "onion."];

fn fqdn(text: &str) -> Name {
    Name::from_ascii(text).expect("fixed special-zone name")
}

fn origins() -> impl Iterator<Item = Name> {
    [
        "localhost.",
        "home.arpa.",
        "resolver.arpa.",
        "service.arpa.",
        "0.in-addr.arpa.",
        "10.in-addr.arpa.",
        "127.in-addr.arpa.",
        "168.192.in-addr.arpa.",
        "254.169.in-addr.arpa.",
        "2.0.192.in-addr.arpa.",
        "100.51.198.in-addr.arpa.",
        "113.0.203.in-addr.arpa.",
        "255.255.255.255.in-addr.arpa.",
        "d.f.ip6.arpa.",
        "8.e.f.ip6.arpa.",
        "9.e.f.ip6.arpa.",
        "a.e.f.ip6.arpa.",
        "b.e.f.ip6.arpa.",
        "8.b.d.0.1.0.0.2.ip6.arpa.",
    ]
    .into_iter()
    .map(fqdn)
    .chain((16..=31).map(|i| fqdn(&format!("{i}.172.in-addr.arpa."))))
    .chain((64..=127).map(|i| fqdn(&format!("{i}.100.in-addr.arpa."))))
    .chain([
        Name::from(Ipv6Addr::UNSPECIFIED),
        Name::from(Ipv6Addr::LOCALHOST),
    ])
}

struct Zone {
    // The four nonexistent suffixes carry the parent (root) SOA only.
    soa: Record,
    records: Vec<Record>,
}

impl Zone {
    fn new(origin: Name, mut records: Vec<Record>) -> Self {
        // The reference starts at serial 1 with SOA and NS in place.
        // Each subsequent address or PTR insertion increments the serial.
        let serial = 1 + u32::try_from(records.len()).expect("fixed special record count");
        let data = SOA::new(
            origin.clone(),
            fqdn("nobody.invalid."),
            serial,
            3600,
            1200,
            604800,
            SOA_TTL,
        );
        let soa = Record::from_rdata(origin.clone(), SOA_TTL, RData::SOA(data));
        if !origin.is_root() {
            records.push(Record::from_rdata(
                origin.clone(),
                NS_TTL,
                RData::NS(NS(origin)),
            ));
        }
        Self { soa, records }
    }
}

static ZONES: LazyLock<SuffixIndex<Box<Zone>>> = LazyLock::new(|| {
    let mut index = SuffixIndex::default();
    let mut add = |name: &Name, zone: Zone| {
        let labels = name.iter().collect::<Vec<_>>();
        let old = index
            .insert(&labels, Box::new(zone))
            .expect("fixed special origin");
        assert!(old.is_none(), "duplicate special origin {name}");
    };
    let localhost = fqdn("localhost.");
    let v4 = Name::from(Ipv4Addr::LOCALHOST);
    let v6 = Name::from(Ipv6Addr::LOCALHOST);
    for origin in origins() {
        let records = if origin == localhost {
            vec![
                Record::from_rdata(origin.clone(), RECORD_TTL, RData::A(A(Ipv4Addr::LOCALHOST))),
                Record::from_rdata(
                    origin.clone(),
                    RECORD_TTL,
                    RData::AAAA(AAAA(Ipv6Addr::LOCALHOST)),
                ),
            ]
        } else if origin.zone_of(&v4) || origin == v6 {
            let owner = if origin == v6 { &v6 } else { &v4 };
            vec![Record::from_rdata(
                owner.clone(),
                RECORD_TTL,
                RData::PTR(PTR(localhost.clone())),
            )]
        } else {
            vec![]
        };
        add(&origin, Zone::new(origin.clone(), records));
    }
    for suffix in ABSENT {
        add(&fqdn(suffix), Zone::new(Name::root(), vec![]));
    }
    index
});

pub(super) fn answer(request: &Datagram, name: &Name, kind: RecordType) -> Option<Datagram> {
    let (_, zone) = ZONES
        .longest_match(&name.iter().collect::<Vec<_>>())
        .ok()??;
    // Leave DS at each special apex and all DS under nonexistent suffixes
    // to the parent lookup. Descendants of a served apex follow local DNS rules.
    if kind == RecordType::DS && (zone.soa.name.is_root() || name == &zone.soa.name) {
        return None;
    }
    let records = std::iter::once(&zone.soa).chain(&zone.records);
    let answers: Vec<_> = records
        .clone()
        .filter(|r| r.name == *name && (kind == RecordType::ANY || kind == r.record_type()))
        .cloned()
        .collect();
    let mut status = ResponseCode::NoError;
    let mut authority = vec![];
    let mut additional = vec![];
    if answers.is_empty() {
        // Empty nonterminals above the IPv4 PTR exist but have no RRset.
        if !records.into_iter().any(|r| name.zone_of(&r.name)) {
            status = ResponseCode::NXDomain;
        }
        authority.push(zone.soa.clone());
    } else if kind == RecordType::NS {
        additional.extend(
            zone.records
                .iter()
                .filter(|r| matches!(r.record_type(), RecordType::A | RecordType::AAAA))
                .cloned(),
        );
    }
    Some(
        request
            .reply(status, false, 1232)
            .with_zone_records(true, answers, authority, additional),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{Message, MessageType, OpCode, Query};

    fn ask(name: &Name, kind: RecordType) -> Option<Message> {
        let mut query = Message::new(109, MessageType::Query, OpCode::Query);
        query.metadata.recursion_desired = true;
        query.add_query(Query::query(name.clone(), kind));
        let request = Datagram::decode(&query.to_vec().unwrap()).unwrap();
        let reply = answer(&request, name, kind)?;
        assert!(reply.is_answer_to(&request));
        assert!(reply.is_authoritative() && reply.recursion_desired());
        Some(Message::from_vec(&reply.encode_public().unwrap()).unwrap())
    }

    fn negative(owner: &str, kind: RecordType, status: ResponseCode, origin: &str) {
        let reply = ask(&fqdn(owner), kind).unwrap();
        assert_eq!(reply.metadata.response_code, status, "{owner}");
        assert!(reply.answers.is_empty());
        assert_eq!(reply.authorities.len(), 1);
        let soa = &reply.authorities[0];
        assert_eq!(soa.name, fqdn(origin));
        assert_eq!(soa.record_type(), RecordType::SOA);
        assert_eq!(soa.ttl, 900);
    }

    #[test]
    fn all_served_apexes_have_default_ns_soa_and_parent_side_ds() {
        assert_eq!(origins().count(), 101);
        for origin in origins() {
            assert!(ask(&origin, RecordType::DS).is_none());
            let ns = ask(&origin, RecordType::NS).unwrap();
            assert_eq!(ns.answers.len(), 1);
            assert_eq!(ns.answers[0].ttl, 14400);
            assert_eq!(ns.answers[0].data, RData::NS(NS(origin.clone())));
            let soa = ask(&origin, RecordType::SOA).unwrap();
            assert_eq!(soa.answers.len(), 1);
            assert_eq!(soa.answers[0].ttl, 900);
            let serial = if origin == fqdn("localhost.") {
                3
            } else if origin == fqdn("127.in-addr.arpa.")
                || origin == Name::from(Ipv6Addr::LOCALHOST)
            {
                2
            } else {
                1
            };
            assert_eq!(
                soa.answers[0].data,
                RData::SOA(SOA::new(
                    origin,
                    fqdn("nobody.invalid."),
                    serial,
                    3600,
                    1200,
                    604800,
                    900
                ))
            );
        }
    }

    #[test]
    fn localhost_records_are_exact_and_reverse_both_families() {
        let host = fqdn("LoCaLhOsT.");
        let addresses = [
            RData::A(A::new(127, 0, 0, 1)),
            RData::AAAA(AAAA(Ipv6Addr::LOCALHOST)),
        ];
        let ns = ask(&host, RecordType::NS).unwrap();
        assert_eq!(ns.additionals.len(), 2);
        for address in addresses {
            let msg = ask(&host, address.record_type()).unwrap();
            assert_eq!(msg.answers[0].data, address);
            assert_eq!(msg.answers[0].ttl, 3600);
            assert!(ns.additionals.contains(&msg.answers[0]));
        }
        assert_eq!(ask(&host, RecordType::ANY).unwrap().answers.len(), 4);
        for owner in [
            fqdn("1.0.0.127.IN-ADDR.ARPA."),
            Name::from(Ipv6Addr::LOCALHOST),
        ] {
            let ptr = ask(&owner, RecordType::PTR).unwrap();
            assert_eq!(ptr.answers[0].data, RData::PTR(PTR(host.clone())));
            assert_eq!(ptr.answers[0].ttl, 3600);
        }
        negative(
            "localhost.",
            RecordType::TXT,
            ResponseCode::NoError,
            "localhost.",
        );
        negative(
            "sub.localhost.",
            RecordType::DS,
            ResponseCode::NXDomain,
            "localhost.",
        );
        for owner in [
            "0.127.in-addr.arpa.",
            "0.0.127.in-addr.arpa.",
            "1.0.0.127.in-addr.arpa.",
        ] {
            negative(
                owner,
                RecordType::DS,
                ResponseCode::NoError,
                "127.in-addr.arpa.",
            );
        }
        negative(
            "2.0.0.127.in-addr.arpa.",
            RecordType::PTR,
            ResponseCode::NXDomain,
            "127.in-addr.arpa.",
        );
    }

    #[test]
    fn negative_suffixes_keep_label_boundaries_and_allow_ds() {
        for suffix in ["TeSt.", "invalid.", "local.", "onion."] {
            for owner in [suffix.to_string(), format!("sub.{suffix}")] {
                negative(&owner, RecordType::A, ResponseCode::NXDomain, ".");
                assert!(ask(&fqdn(&owner), RecordType::DS).is_none());
            }
        }
        for owner in [
            "notest.",
            "example.com.",
            "notlocalhost.",
            "xhome.arpa.",
            "localhost.example.",
            "15.172.in-addr.arpa.",
            "32.172.in-addr.arpa.",
            "63.100.in-addr.arpa.",
            "128.100.in-addr.arpa.",
            "c.e.f.ip6.arpa.",
            "c.f.ip6.arpa.",
        ] {
            assert!(ask(&fqdn(owner), RecordType::A).is_none(), "{owner}");
        }
        for origin in [
            "home.arpa.",
            "resolver.arpa.",
            "service.arpa.",
            "16.172.in-addr.arpa.",
            "31.172.in-addr.arpa.",
            "64.100.in-addr.arpa.",
            "127.100.in-addr.arpa.",
            "D.F.IP6.ARPA.",
            "8.E.F.IP6.ARPA.",
            "b.e.f.ip6.arpa.",
        ] {
            negative(
                &format!("sub.{origin}"),
                RecordType::A,
                ResponseCode::NXDomain,
                origin,
            );
        }
    }
}
