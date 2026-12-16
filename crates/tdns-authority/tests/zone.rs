//! Exercise the public manifest, lookup and persistence interfaces together.
use std::fs;
use std::path::PathBuf;

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{
    DNSClass, Name, RData, RecordType,
    rdata::{A, NS},
};
use serde_json::{Value, json};
use tdns_authority::{Snapshot, Store};
use tdns_wire::datagram::Datagram;

const ORIGIN: &str = "example.org.";
const CHILD: &str = "child.example.org.";
const NS_CHILD: &str = "ns.child.example.org.";

fn rr(owner: &str, kind: &str, value: &str) -> Value {
    json!({"name":owner,"type":kind,"value":value,"ttl":60})
}

fn zone(origin: &str, records: Vec<Value>) -> Value {
    json!({"origin":origin, "primary":format!("ns.{origin}"), "serial":1, "records":records})
}

fn manifest(generation: u64, zones: &[Value]) -> Vec<u8> {
    serde_json::to_vec(&json!({"generation":generation, "zones":zones})).unwrap()
}

fn snapshot(records: Vec<Value>) -> Snapshot {
    Snapshot::parse(&manifest(1, &[zone(ORIGIN, records)])).unwrap()
}

fn name(owner: &str) -> Name {
    Name::from_ascii(owner).unwrap()
}

fn question(owner: &str, kind: RecordType) -> Datagram {
    let mut query = Message::new(109, MessageType::Query, OpCode::Query);
    query.add_query(Query::query(name(owner), kind));
    Datagram::decode(&query.to_vec().unwrap()).unwrap()
}

fn lookup(snapshot: &Snapshot, owner: &str, kind: RecordType) -> Message {
    let request = question(owner, kind);
    let response = snapshot.answer(&request).expect("zone should match");
    assert!(response.is_answer_to(&request));
    assert!(!response.recursion_desired());
    Message::from_vec(&response.encode_public().unwrap()).unwrap()
}

fn negative(msg: Message, code: ResponseCode, origin: &str) {
    assert!(msg.metadata.authoritative);
    assert_eq!(msg.metadata.response_code, code);
    assert!(msg.answers.is_empty());
    assert_eq!(msg.authorities.len(), 1);
    assert_eq!(msg.authorities[0].name, name(origin));
    assert_eq!(msg.authorities[0].record_type(), RecordType::SOA);
}

#[test]
fn wildcard_synthesis_stops_at_the_closest_encloser() {
    let s = snapshot(vec![
        rr("*.example.org.", "A", "192.0.2.1"),
        rr("leaf.branch.example.org.", "A", "192.0.2.2"),
        rr("exact.example.org.", "TXT", "occupied"),
    ]);
    let owner = "Two.Levels.Example.Org.";
    let hit = lookup(&s, owner, RecordType::A);
    assert!(hit.metadata.authoritative);
    assert_eq!(hit.answers.len(), 1);
    assert_eq!(hit.answers[0].name, name(owner));
    assert_eq!(hit.answers[0].data, RData::A(A::new(192, 0, 2, 1)));
    // A real owner and an empty nonterminal both suppress the wildcard.
    for owner in ["exact.example.org.", "branch.example.org."] {
        negative(
            lookup(&s, owner, RecordType::A),
            ResponseCode::NoError,
            ORIGIN,
        );
    }
    negative(
        lookup(&s, "missing.branch.example.org.", RecordType::A),
        ResponseCode::NXDomain,
        ORIGIN,
    );
    negative(
        lookup(&s, "missing.example.org.", RecordType::AAAA),
        ResponseCode::NoError,
        ORIGIN,
    );
    assert!(
        s.answer(&question("notexample.org.", RecordType::A))
            .is_none()
    );
}

#[test]
fn cname_chains_stop_at_requested_type_and_cycles_fail() {
    let alias = "alias.example.org.";
    let target = "target.example.org.";
    let s = snapshot(vec![
        rr(alias, "CNAME", target),
        rr(target, "A", "192.0.2.7"),
        rr("a.example.org.", "CNAME", "b.example.org."),
        rr("b.example.org.", "CNAME", "a.example.org."),
    ]);
    let msg = lookup(&s, alias, RecordType::A);
    assert!(msg.metadata.authoritative);
    assert_eq!(msg.answers.len(), 2);
    assert_eq!(msg.answers[0].record_type(), RecordType::CNAME);
    assert_eq!(msg.answers[1].name, name(target));
    assert_eq!(msg.answers[1].data, RData::A(A::new(192, 0, 2, 7)));
    assert_eq!(
        lookup(&s, alias, RecordType::CNAME).answers,
        msg.answers[..1]
    );
    let cycle = lookup(&s, "a.example.org.", RecordType::A);
    assert_eq!(cycle.metadata.response_code, ResponseCode::ServFail);
    assert!(cycle.answers.is_empty());
}

#[test]
fn referral_includes_glue_but_child_authority_does_not_replace_parent_ds() {
    let parent = zone(
        ORIGIN,
        vec![
            rr(CHILD, "NS", NS_CHILD),
            rr(CHILD, "NS", "outside.example.net."),
            rr(NS_CHILD, "A", "192.0.2.3"),
        ],
    );
    let s = Snapshot::parse(&manifest(1, std::slice::from_ref(&parent))).unwrap();
    // Even the glue owner is below the cut. Its address is not an authoritative answer.
    let response = lookup(&s, NS_CHILD, RecordType::A);
    assert!(!response.metadata.authoritative);
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(response.answers.is_empty());
    assert_eq!(response.authorities.len(), 2);
    for ns in [NS_CHILD, "outside.example.net."] {
        assert!(
            response
                .authorities
                .iter()
                .any(|r| r.name == name(CHILD) && r.data == RData::NS(NS(name(ns))))
        );
    }
    assert_eq!(response.additionals.len(), 1);
    assert_eq!(response.additionals[0].name, name(NS_CHILD));
    assert_eq!(response.additionals[0].data, RData::A(A::new(192, 0, 2, 3)));
    negative(
        lookup(&s, CHILD, RecordType::DS),
        ResponseCode::NoError,
        ORIGIN,
    );

    let child = zone(CHILD, vec![rr(NS_CHILD, "A", "192.0.2.4")]);
    let both = Snapshot::parse(&manifest(2, &[parent, child])).unwrap();
    let local = lookup(&both, NS_CHILD, RecordType::A);
    assert!(local.metadata.authoritative);
    assert_eq!(local.answers[0].data, RData::A(A::new(192, 0, 2, 4)));
    negative(
        lookup(&both, CHILD, RecordType::DS),
        ResponseCode::NoError,
        ORIGIN,
    );
    negative(
        lookup(&both, CHILD, RecordType::AAAA),
        ResponseCode::NoError,
        CHILD,
    );
    let apex = lookup(&both, CHILD, RecordType::NS);
    assert!(apex.metadata.authoritative);
    assert_eq!(apex.answers[0].data, RData::NS(NS(name(NS_CHILD))));
    // S06-NS-001. The hosted child's address wins over the parent glue.
    assert_eq!(apex.additionals, local.answers);
    assert_eq!(apex.additionals[0].ttl, 60);
}

#[test]
fn apex_ns_includes_only_hosted_addresses_in_the_same_snapshot() {
    let mut second = rr(ORIGIN, "NS", "ns.example.net.");
    second["ttl"] = json!(300);
    let mut delegated = rr(ORIGIN, "NS", NS_CHILD);
    delegated["ttl"] = json!(300);
    let parent = zone(
        ORIGIN,
        vec![
            second,
            delegated,
            rr("*.example.org.", "AAAA", "2001:db8::1"),
            rr(CHILD, "NS", NS_CHILD),
            rr(NS_CHILD, "A", "192.0.2.3"),
        ],
    );
    let other = zone(
        "example.net.",
        vec![
            rr("ns.example.net.", "A", "192.0.2.4"),
            rr("ns.example.net.", "TXT", "unrelated"),
        ],
    );
    let s = Snapshot::parse(&manifest(1, &[parent, other])).unwrap();
    let apex = lookup(&s, ORIGIN, RecordType::NS);
    assert_eq!(apex.answers.len(), 3);
    assert_eq!(apex.additionals.len(), 2);
    assert_eq!(apex.additionals[0].name, name("ns.example.org."));
    assert_eq!(apex.additionals[0].record_type(), RecordType::AAAA);
    assert_eq!(apex.additionals[1].name, name("ns.example.net."));
    assert_eq!(apex.additionals[1].data, RData::A(A::new(192, 0, 2, 4)));
    assert!(lookup(&s, ORIGIN, RecordType::SOA).additionals.is_empty());
}

#[test]
fn apex_ns_budget_omits_whole_optional_rrsets() {
    let mut records = Vec::new();
    for server in ["ns", "ns2", "ns3"] {
        let host = format!("{server}.example.org.");
        if server != "ns" {
            let mut ns = rr(ORIGIN, "NS", &host);
            ns["ttl"] = json!(300);
            records.push(ns);
        }
        for i in 1..=64 {
            records.push(rr(&host, "AAAA", &format!("2001:db8::{i:x}")));
        }
    }
    let s = snapshot(records);
    let apex = lookup(&s, ORIGIN, RecordType::NS);
    assert_eq!(apex.answers.len(), 3);
    // Two full RRsets fit in the conservative 50,000-byte response budget.
    assert_eq!(apex.additionals.len(), 128);
    for server in ["ns.example.org.", "ns2.example.org."] {
        let owner = name(server);
        assert_eq!(
            apex.additionals.iter().filter(|r| r.name == owner).count(),
            64
        );
    }
}

#[test]
fn non_root_apex_ds_requires_a_parent_side_delegation() {
    // S06-DS-001. A child zone never supplies its own DS denial.
    let child = zone(CHILD, vec![]);
    let q = question(CHILD, RecordType::DS);
    for zones in [vec![child.clone()], vec![zone(ORIGIN, vec![]), child]] {
        let s = Snapshot::parse(&manifest(1, &zones)).unwrap();
        assert!(s.answer(&q).is_none());
    }
    let mut root = zone(".", vec![]);
    root["primary"] = json!("ns.root.");
    let root = Snapshot::parse(&manifest(1, &[root])).unwrap();
    negative(
        lookup(&root, ".", RecordType::DS),
        ResponseCode::NoError,
        ".",
    );
}

#[test]
fn q035_opaque_records_do_not_create_or_change_legacy_delegations() {
    let legacy = vec![rr(CHILD, "NS", NS_CHILD), rr(NS_CHILD, "A", "192.0.2.10")];
    let baseline = snapshot(legacy.clone());
    for kind in ["DELEG", "DELEGPARAM"] {
        let opaque = rr(CHILD, kind, "ff780003c00c00");
        let mut mixed = legacy.clone();
        mixed.push(opaque.clone());
        let augmented = snapshot(mixed);
        for (owner, ty) in [
            (CHILD, RecordType::NS),
            (NS_CHILD, RecordType::A),
            (CHILD, RecordType::DS),
        ] {
            let expected = lookup(&baseline, owner, ty).to_vec().unwrap();
            assert_eq!(lookup(&augmented, owner, ty).to_vec().unwrap(), expected);
        }
        let only = snapshot(vec![opaque]);
        negative(
            lookup(&only, CHILD, RecordType::NS),
            ResponseCode::NoError,
            ORIGIN,
        );
        negative(
            lookup(&only, NS_CHILD, RecordType::A),
            ResponseCode::NXDomain,
            ORIGIN,
        );
    }
}

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        for i in 0u32.. {
            let path = std::env::temp_dir().join(format!("tdns-zone-{}-{i}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("test directory: {e}"),
            }
        }
        unreachable!()
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn q035_opaque_types_survive_public_wire_export_and_restart() {
    // Temporary IANA assignments of 2026-10-16. These bytes are deliberately
    // opaque. No parameter parsing or draft-specific routing is expected.
    let bytes = manifest(
        1,
        &[zone(
            ORIGIN,
            vec![
                rr(CHILD, "DELEG", "ff780003c00c00"),
                rr(CHILD, "DELEGPARAM", "00ab00"),
                rr(CHILD, "TYPE65003", "c00c33"),
            ],
        )],
    );
    let dir = Directory::new();
    let store = Store::open(&dir.0).unwrap();
    store.publish(&bytes).unwrap();
    let first = store.snapshot();
    drop(store);
    let exported = fs::read(dir.0.join("authority.json")).unwrap();
    assert_eq!(exported, bytes);
    let imported = Snapshot::parse(&exported).unwrap();
    let restarted = Store::open(&dir.0).unwrap().snapshot();
    for snapshot in [&*first, &imported, &*restarted] {
        for (code, payload) in [
            (61_440, &[0xff, 0x78, 0, 3, 0xc0, 0x0c, 0][..]),
            (54, &[0, 0xab, 0][..]),
            (65_003, &[0xc0, 0x0c, 0x33][..]),
        ] {
            let kind = RecordType::from(code);
            let msg = lookup(snapshot, CHILD, kind);
            assert!(msg.metadata.authoritative);
            assert_eq!(msg.answers.len(), 1);
            let record = &msg.answers[0];
            assert_eq!(record.dns_class, DNSClass::IN);
            assert_eq!(
                (record.name.clone(), record.record_type(), record.ttl),
                (name(CHILD), kind, 60)
            );
            let wire = Datagram::decode(&msg.to_vec().unwrap()).unwrap();
            assert_eq!(wire.opaque_records().collect::<Vec<_>>(), [(code, payload)]);
        }
        negative(
            lookup(snapshot, CHILD, RecordType::A),
            ResponseCode::NoError,
            ORIGIN,
        );
    }
}

#[test]
fn q034_catalogue_cannot_be_a_served_primary_or_forwarder() {
    // Authority manifests do not define catalogue zones. A hosted zone with
    // the same name as a catalogue cannot fill both roles, in either order.
    let mut member = zone(ORIGIN, vec![]);
    member["catalogue"] = json!("EXAMPLE.ORG.");
    assert!(Snapshot::parse(&manifest(1, &[member.clone()])).is_err());

    let owner = "catalog.example.net.";
    member["catalogue"] = json!("CATALOG.example.NET.");
    let dir = Directory::new();
    let store = Store::open(&dir.0).unwrap();
    let valid = manifest(1, &[member.clone()]);
    store.publish(&valid).unwrap();
    for other in [
        zone(owner, vec![]),
        json!({"origin":owner,"forwarder":"branch","serial":1,"records":[]}),
    ] {
        for zones in [[member.clone(), other.clone()], [other, member.clone()]] {
            let error = store.publish(&manifest(2, &zones)).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
            assert_eq!(store.snapshot().generation(), 1);
            assert_eq!(fs::read(dir.0.join("authority.json")).unwrap(), valid);
        }
    }
    drop(store);
    assert_eq!(Store::open(&dir.0).unwrap().snapshot().generation(), 1);
}

#[test]
fn q034_publication_respects_catalogue_ownership_and_serial_arithmetic() {
    fn config(generation: u64, serial: u32, catalogue: &str, address: &str) -> Vec<u8> {
        let mut member = zone(ORIGIN, vec![rr(ORIGIN, "A", address)]);
        member["catalogue"] = json!(catalogue);
        member["serial"] = json!(serial);
        manifest(generation, &[member])
    }
    let dir = Directory::new();
    let store = Store::open(&dir.0).unwrap();
    let owner = "catalog.example.net.";
    store
        .publish(&config(1, u32::MAX, owner, "192.0.2.1"))
        .unwrap();
    let next = config(2, 0, owner, "192.0.2.2");
    store.publish(&next).unwrap();
    let current = store.snapshot();
    let soa = lookup(&current, ORIGIN, RecordType::SOA);
    assert!(matches!(&soa.answers[0].data, RData::SOA(data) if data.serial == 0));
    for (serial, catalogue) in [
        (u32::MAX, owner),
        (1 << 31, owner),
        (0, owner),
        (1, "other.example.net."),
    ] {
        let bytes = config(3, serial, catalogue, "192.0.2.3");
        let candidate = Snapshot::parse(&bytes).unwrap();
        assert!(current.validate_successor(&candidate).is_err());
        assert!(store.publish(&bytes).is_err());
        assert_eq!(store.snapshot().generation(), 2);
        assert_eq!(fs::read(dir.0.join("authority.json")).unwrap(), next);
    }
    store.publish(&config(3, 1, owner, "192.0.2.3")).unwrap();
    assert_eq!(store.snapshot().generation(), 3);
}

#[test]
fn malformed_or_conflicting_records_reject_the_whole_manifest() {
    let good = rr(CHILD, "A", "192.0.2.2");
    for invalid in [
        rr("outside.example.net.", "A", "192.0.2.1"),
        rr("relative", "A", "192.0.2.1"),
        rr(CHILD, "CNAME", "other.example.org."),
        rr(CHILD, "AAAA", "192.0.2.1"),
        rr(CHILD, "TYPE65003", "abc"),
        rr(CHILD, "DELEG", "xx"),
        rr(CHILD, "TYPE65280", "aabb"),
        rr(CHILD, "TYPE65281", "aabb"),
        rr(CHILD, "TYPE65282", "aabb"),
        rr(CHILD, "TYPE1", "c0000201"),
    ] {
        let bad = zone(ORIGIN, vec![good.clone(), invalid.clone()]);
        assert!(Snapshot::parse(&manifest(1, &[bad])).is_err(), "{invalid}");
    }
    let parent = zone(ORIGIN, vec![good]);
    let alias = zone("EXAMPLE.ORG.", vec![]);
    assert!(Snapshot::parse(&manifest(1, &[parent, alias])).is_err());
}

#[test]
fn q034_rejected_takeover_and_catalogue_refresh_leave_independent_zone_intact() {
    let independent = zone(ORIGIN, vec![rr(ORIGIN, "A", "192.0.2.42")]);
    let neighbour = "member.example.net.";
    let mut member = zone(neighbour, vec![rr(neighbour, "A", "192.0.2.1")]);
    member["catalogue"] = json!("catalog.example.net.");
    let dir = Directory::new();
    let store = Store::open(&dir.0).unwrap();
    store
        .publish(&manifest(1, &[independent.clone(), member.clone()]))
        .unwrap();

    let mut takeover = zone(ORIGIN, vec![rr(ORIGIN, "A", "192.0.2.99")]);
    takeover["serial"] = json!(2);
    takeover["catalogue"] = member["catalogue"].clone();
    member["serial"] = json!(2);
    member["records"][0]["value"] = json!("192.0.2.2");
    assert!(
        store
            .publish(&manifest(2, &[takeover, member.clone()]))
            .is_err()
    );
    let stable = store.snapshot();
    assert_eq!(stable.generation(), 1);
    assert_eq!(
        lookup(&stable, neighbour, RecordType::A).answers[0].data,
        RData::A(A::new(192, 0, 2, 1))
    );

    store
        .publish(&manifest(2, &[independent.clone(), member]))
        .unwrap();
    let refreshed = store.snapshot();
    assert_eq!(
        lookup(&refreshed, neighbour, RecordType::A).answers[0].data,
        RData::A(A::new(192, 0, 2, 2))
    );
    store.publish(&manifest(3, &[independent])).unwrap();
    drop(store);
    let restored = Store::open(&dir.0).unwrap().snapshot();
    assert_eq!(restored.generation(), 3);
    assert!(
        restored
            .answer(&question(neighbour, RecordType::A))
            .is_none()
    );
    for snap in [stable, refreshed, restored] {
        assert_eq!(
            lookup(&snap, ORIGIN, RecordType::A).answers[0].data,
            RData::A(A::new(192, 0, 2, 42))
        );
        let soa = lookup(&snap, ORIGIN, RecordType::SOA);
        assert!(matches!(&soa.answers[0].data, RData::SOA(data) if data.serial == 1));
    }
}

#[test]
fn q034_pinned_alias_and_serial_stay_together_across_publication() {
    use std::sync::mpsc::sync_channel;
    use std::time::Duration;

    const ALIAS: &str = "alias.example.org.";
    const WAIT: Duration = Duration::from_secs(5);

    fn candidate(generation: u8, target: &str) -> Vec<u8> {
        let mut member = zone(
            ORIGIN,
            vec![
                rr(ALIAS, "CNAME", target),
                rr(target, "A", &format!("192.0.2.{generation}")),
            ],
        );
        member["serial"] = json!(generation);
        manifest(generation.into(), &[member])
    }

    fn check(s: &Snapshot, generation: u8, target: &str) {
        assert_eq!(s.generation(), u64::from(generation));
        let soa = lookup(s, ORIGIN, RecordType::SOA);
        assert!(
            matches!(&soa.answers[0].data, RData::SOA(data) if data.serial == u32::from(generation))
        );
        let reply = lookup(s, ALIAS, RecordType::A);
        assert_eq!(reply.answers.len(), 2);
        assert!(matches!(&reply.answers[0].data, RData::CNAME(alias) if alias.0 == name(target)));
        assert_eq!(reply.answers[1].name, name(target));
        assert_eq!(
            reply.answers[1].data,
            RData::A(A::new(192, 0, 2, generation))
        );
    }

    let dir = Directory::new();
    let store = Store::open(&dir.0).unwrap();
    let old = "old.example.org.";
    let new = "new.example.org.";
    store.publish(&candidate(1, old)).unwrap();
    std::thread::scope(|scope| {
        let (ready, pinned) = sync_channel(0);
        let (resume, published) = sync_channel(0);
        let reader = &store;
        scope.spawn(move || {
            let previous = reader.snapshot();
            ready.send(()).unwrap();
            published.recv_timeout(WAIT).unwrap();
            check(&previous, 1, old);
            check(&reader.snapshot(), 2, new);
        });
        pinned.recv_timeout(WAIT).unwrap();
        store.publish(&candidate(2, new)).unwrap();
        resume.send(()).unwrap();
    });
    drop(store);
    check(&Store::open(&dir.0).unwrap().snapshot(), 2, new);
}

#[test]
fn parent_ds_and_child_alias_target_come_from_the_same_snapshot() {
    let digest = "ab".repeat(32);
    let value = format!("1234 15 2 {digest}");
    let alias = "alias.example.org.";
    let parent = zone(
        ORIGIN,
        vec![
            rr(alias, "CNAME", NS_CHILD),
            rr(CHILD, "NS", NS_CHILD),
            rr(CHILD, "DS", &value),
            rr(CHILD, "DELEG", "001122"),
            rr(NS_CHILD, "A", "192.0.2.3"),
        ],
    );
    let child = zone(CHILD, vec![rr(NS_CHILD, "A", "192.0.2.4")]);
    let both = Snapshot::parse(&manifest(1, &[parent, child])).unwrap();
    let ds = lookup(&both, CHILD, RecordType::DS);
    assert!(ds.metadata.authoritative);
    assert_eq!(ds.answers.len(), 1);
    assert_eq!(ds.answers[0].record_type(), RecordType::DS);
    assert_eq!(ds.answers[0].name, name(CHILD));
    assert!(ds.to_vec().unwrap().ends_with(&[0xab; 32]));
    let result = lookup(&both, alias, RecordType::A);
    assert_eq!(result.answers.len(), 2);
    assert_eq!(result.answers[1].data, RData::A(A::new(192, 0, 2, 4)));
    for records in [
        vec![rr(CHILD, "DS", &value)],
        vec![rr(CHILD, "NS", NS_CHILD), rr(CHILD, "DS", "1234 15 2 ab")],
        vec![rr(CHILD, "DELEG", "+1")],
    ] {
        assert!(Snapshot::parse(&manifest(1, &[zone(ORIGIN, records)])).is_err());
    }
}

#[test]
fn forwarder_identity_and_missing_targets_are_checked_without_network_access() {
    use tdns_authority::LookupResult;
    let input = |generation, serial, target: &str| {
        manifest(
            generation,
            &[json!({
                "origin":ORIGIN, "serial":serial, "forwarder":target, "records":[
                    rr("web.example.org.","CNAME","www.example.org."),
                    rr("host.example.org.","AAAA","2001:db8::1"),
                    rr(CHILD,"NS",NS_CHILD),
                ]
            })],
        )
    };
    let first = Snapshot::parse(&input(1, 1, "peer_1")).unwrap();
    let renamed = Snapshot::parse(&input(2, 1, "peer_2")).unwrap();
    assert!(first.validate_successor(&renamed).is_err());
    let advanced = Snapshot::parse(&input(2, 2, "peer_2")).unwrap();
    first.validate_successor(&advanced).unwrap();
    assert!(first.check_forwarders(|name| name == "peer_1").is_ok());
    assert!(first.check_forwarders(|name| name == "peer_2").is_err());
    for name in ["www.example.org.", "host.example.org.", ORIGIN] {
        assert!(matches!(first.lookup(&question(name,RecordType::A),true),
                         LookupResult::Forward(peer) if &*peer == "peer_1"));
    }
    let alias = lookup(&first, "web.example.org.", RecordType::A);
    assert_eq!(alias.answers.len(), 1);
    assert_eq!(alias.answers[0].record_type(), RecordType::CNAME);
    assert!(alias.authorities.is_empty());
    assert_eq!(
        lookup(&first, "host.example.org.", RecordType::AAAA)
            .answers
            .len(),
        1
    );
    let referral = lookup(&first, NS_CHILD, RecordType::A);
    assert!(!referral.metadata.authoritative);
    assert_eq!(referral.authorities[0].record_type(), RecordType::NS);
    for bad in ["", "two words", "host:53", "a.b", &"x".repeat(65)] {
        assert!(Snapshot::parse(&input(1, 1, bad)).is_err());
    }
    for bad in [
        json!({"origin":ORIGIN,"serial":1,"records":[]}),
        json!({"origin":ORIGIN,"serial":1,"records":[],"primary":"ns.example.org.","forwarder":"x"}),
        json!({"origin":ORIGIN,"serial":1,"records":[rr(ORIGIN,"NS","ns.example.org.")],"forwarder":"x"}),
    ] {
        assert!(Snapshot::parse(&manifest(1, &[bad])).is_err());
    }
}
