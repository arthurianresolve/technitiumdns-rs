//! S06-LOCAL-001/002 and S06-PUBLISH-001/002, candidate-only view extension.
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query},
    rr::{Name, RecordType},
};
use serde_json::{Value, json};
use std::{
    fs,
    net::IpAddr,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
use tdns_authority::{Snapshot, Store};
use tdns_wire::datagram::Datagram;

fn zone(address: &str, serial: u32) -> Value {
    json!({"origin":"example.org.","serial":serial,"primary":"ns.example.org.",
        "records":[{"name":"host.example.org.","type":"A","ttl":60,"value":address}]})
}

fn manifest(generation: u64) -> Value {
    json!({"generation":generation,"zones":[zone("192.0.2.1", 1)],"views":[
        {"name":"broad","clients":["192.0.2.0/24","2001:db8::/32"],"zones":[zone("192.0.2.2",1)]},
        {"name":"narrow","clients":["192.0.2.128/25","2001:db8:1::/48"],"zones":[zone("192.0.2.3",1)]},
        {"name":"empty","clients":["198.51.100.0/24"],"zones":[]}
    ]})
}

fn answer(snapshot: &Snapshot, client: &str) -> Option<String> {
    answer_selected(snapshot.for_client(client.parse::<IpAddr>().unwrap()))
}

fn answer_at(snapshot: &Snapshot, client: &str, destination: &str) -> Option<String> {
    answer_selected(snapshot.for_ingress(
        client.parse::<IpAddr>().unwrap(),
        destination.parse::<IpAddr>().unwrap(),
    ))
}

fn answer_selected(snapshot: &Snapshot) -> Option<String> {
    let mut query = Message::new(73, MessageType::Query, OpCode::Query);
    query.add_query(Query::query(
        Name::from_ascii("host.example.org.").unwrap(),
        RecordType::A,
    ));
    let request = Datagram::decode(&query.to_vec().unwrap()).unwrap();
    let response = snapshot.answer(&request)?;
    let response = Message::from_vec(&response.encode_public().unwrap()).unwrap();
    assert_eq!(response.metadata.id, 73);
    assert!(response.metadata.authoritative);
    Some(response.answers[0].data.to_string())
}

#[test]
fn s06_local_001_views_are_complete_namespaces_with_longest_prefix_selection() {
    for reverse in [false, true] {
        let mut input = manifest(1);
        if reverse {
            input["views"].as_array_mut().unwrap().reverse();
        }
        let snapshot = Snapshot::parse(&serde_json::to_vec(&input).unwrap()).unwrap();
        for (client, expected) in [
            ("203.0.113.1", "192.0.2.1"),
            ("192.0.2.10", "192.0.2.2"),
            ("192.0.2.200", "192.0.2.3"),
            ("2001:db8:2::1", "192.0.2.2"),
            ("2001:db8:1::1", "192.0.2.3"),
            ("::ffff:192.0.2.200", "192.0.2.3"),
        ] {
            assert_eq!(answer(&snapshot, client).as_deref(), Some(expected));
        }
        assert_eq!(answer(&snapshot, "198.51.100.1"), None);
    }
}

#[test]
fn s06_local_001_destination_and_client_prefixes_select_namespaces_independent_of_order() {
    for reverse in [false, true] {
        let mut input = manifest(1);
        input["views"] = json!([
            {
                "name":"all-clients",
                "clients":["192.0.2.0/24"],
                "zones":[zone("192.0.2.4",1)]
            },
            {
                "name":"destination-net",
                "clients":["192.0.2.0/24"],
                "destinations":["198.51.100.0/24"],
                "zones":[zone("192.0.2.5",1)]
            },
            {
                "name":"narrow-client",
                "clients":["192.0.2.128/25"],
                "zones":[zone("192.0.2.8",1)]
            },
            {
                "name":"destination-and-client",
                "clients":["192.0.2.128/25"],
                "destinations":["198.51.100.10/32"],
                "zones":[zone("192.0.2.6",1)]
            },
            {
                "name":"other-destination",
                "clients":["192.0.2.0/24"],
                "destinations":["198.51.100.11/32"],
                "zones":[zone("192.0.2.7",1)]
            },
            {
                "name":"ipv6-destination",
                "clients":["2001:db8::/32"],
                "destinations":["2001:db8:100::/48"],
                "zones":[zone("192.0.2.10",1)]
            }
        ]);
        if reverse {
            input["views"].as_array_mut().unwrap().reverse();
        }
        let snapshot = Snapshot::parse(&serde_json::to_vec(&input).unwrap()).unwrap();
        for (client, destination, expected) in [
            ("192.0.2.10", "198.51.100.12", "192.0.2.5"),
            // Destination specificity outranks a more-specific client prefix.
            ("192.0.2.200", "198.51.100.12", "192.0.2.5"),
            // Within one destination, the narrower client prefix wins.
            ("192.0.2.200", "198.51.100.10", "192.0.2.6"),
            ("192.0.2.200", "198.51.100.11", "192.0.2.7"),
            ("192.0.2.200", "203.0.113.1", "192.0.2.8"),
            ("192.0.2.10", "203.0.113.1", "192.0.2.4"),
            ("192.0.3.1", "198.51.100.10", "192.0.2.1"),
            ("192.0.2.200", "::ffff:198.51.100.10", "192.0.2.6"),
            ("2001:db8:1::1", "2001:db8:100::2", "192.0.2.10"),
            ("2001:db8:1::1", "2001:db8:101::2", "192.0.2.1"),
            // An unknown destination cannot match an explicit /0 selector.
            ("192.0.2.10", "0.0.0.0", "192.0.2.4"),
        ] {
            assert_eq!(
                answer_at(&snapshot, client, destination).as_deref(),
                Some(expected),
                "client={client} destination={destination} reverse={reverse}"
            );
        }
    }
}

#[test]
fn invalid_or_ambiguous_view_configurations_fail_before_publication() {
    for change in [
        json!(["not-a-network"]),
        json!(["192.0.2.1/24"]),
        json!(["::ffff:192.0.2.0/120"]),
        json!([]),
    ] {
        let mut input = manifest(1);
        input["views"][0]["clients"] = change;
        assert!(Snapshot::parse(&serde_json::to_vec(&input).unwrap()).is_err());
    }
    let mut input = manifest(1);
    input["views"][1]["clients"] = input["views"][0]["clients"].clone();
    assert!(Snapshot::parse(&serde_json::to_vec(&input).unwrap()).is_err());
    for destinations in [
        json!(["not-a-network"]),
        json!(["198.51.100.1/24"]),
        json!(["::ffff:198.51.100.0/120"]),
    ] {
        let mut input = manifest(1);
        input["views"][0]["destinations"] = destinations;
        assert!(Snapshot::parse(&serde_json::to_vec(&input).unwrap()).is_err());
    }
    let mut input = manifest(1);
    input["views"][0]["destinations"] = json!(["198.51.100.0/24"]);
    input["views"][1]["clients"] = input["views"][0]["clients"].clone();
    input["views"][1]["destinations"] = input["views"][0]["destinations"].clone();
    assert!(Snapshot::parse(&serde_json::to_vec(&input).unwrap()).is_err());
    // An unscoped destination selector and an explicit /0 have equal
    // specificity for IPv4 and cannot distinguish otherwise equal client nets.
    let mut input = manifest(1);
    input["views"][0]["clients"] = json!(["192.0.2.0/24"]);
    input["views"][0]["destinations"] = json!([]);
    input["views"][1]["clients"] = json!(["192.0.2.0/24"]);
    input["views"][1]["destinations"] = json!(["0.0.0.0/0"]);
    assert!(Snapshot::parse(&serde_json::to_vec(&input).unwrap()).is_err());
    for name in ["broad", "unsafe/name", ""] {
        let mut input = manifest(1);
        input["views"][1]["name"] = json!(name);
        assert!(Snapshot::parse(&serde_json::to_vec(&input).unwrap()).is_err());
    }
}

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = Self(std::env::temp_dir().join(format!(
            "tdns-view-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )));
        fs::create_dir(&dir.0).unwrap();
        dir
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn s06_publish_001_view_generations_survive_restart_and_failed_or_stale_commit() {
    let dir = Directory::new();
    let store = Store::open(&dir.0).unwrap();
    store
        .publish(&serde_json::to_vec(&manifest(1)).unwrap())
        .unwrap();
    let old = store.snapshot();
    let mut updated = manifest(2);
    updated["views"][1]["zones"][0] = zone("192.0.2.4", 2);
    updated["views"][1]["destinations"] = json!(["198.51.100.0/24"]);
    let bytes = serde_json::to_vec(&updated).unwrap();
    let preview = store.preview(&bytes).unwrap();
    assert_eq!(preview.changes().len(), 1);
    assert_eq!(preview.changes()[0].view.as_deref(), Some("narrow"));
    assert_eq!(preview.changes()[0].display_name(), "narrow/example.org.");
    assert_eq!(
        preview.view_changes()[0]
            .after
            .as_ref()
            .unwrap()
            .destinations,
        ["198.51.100.0/24"]
    );
    let stale = store.preview(&bytes).unwrap();
    store
        .publish_preview(preview, || Ok(()), |_| Ok(()))
        .unwrap();
    assert!(store.publish_preview(stale, || Ok(()), |_| Ok(())).is_err());
    assert_eq!(answer(&old, "192.0.2.200").as_deref(), Some("192.0.2.3"));
    assert_eq!(
        answer_at(&store.snapshot(), "192.0.2.200", "198.51.100.10").as_deref(),
        Some("192.0.2.4")
    );
    let mut invalid = manifest(3);
    invalid["views"][1]["zones"][0] = zone("192.0.2.5", 1);
    assert!(
        store
            .publish(&serde_json::to_vec(&invalid).unwrap())
            .is_err()
    );
    assert_eq!(store.snapshot().generation(), 2);
    drop(store);
    let store = Store::open(&dir.0).unwrap();
    assert_eq!(
        answer_at(&store.snapshot(), "192.0.2.200", "198.51.100.10").as_deref(),
        Some("192.0.2.4")
    );
    let mut remove = updated.clone();
    remove["generation"] = json!(3);
    remove["views"].as_array_mut().unwrap().remove(1);
    let preview = store
        .preview(&serde_json::to_vec(&remove).unwrap())
        .unwrap();
    assert_eq!(preview.view_changes().len(), 1);
    assert_eq!(
        preview.view_changes()[0]
            .before
            .as_ref()
            .unwrap()
            .destinations,
        ["198.51.100.0/24"]
    );
    assert_eq!(preview.changes()[0].display_name(), "narrow/example.org.");
}
