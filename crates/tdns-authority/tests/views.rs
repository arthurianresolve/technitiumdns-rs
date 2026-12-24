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
    let mut query = Message::new(73, MessageType::Query, OpCode::Query);
    query.add_query(Query::query(
        Name::from_ascii("host.example.org.").unwrap(),
        RecordType::A,
    ));
    let request = Datagram::decode(&query.to_vec().unwrap()).unwrap();
    let response = snapshot
        .for_client(client.parse::<IpAddr>().unwrap())
        .answer(&request)?;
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
    let bytes = serde_json::to_vec(&updated).unwrap();
    let preview = store.preview(&bytes).unwrap();
    assert_eq!(preview.changes().len(), 1);
    assert_eq!(preview.changes()[0].view.as_deref(), Some("narrow"));
    assert_eq!(
        preview.changes()[0].confirmation_name(),
        "narrow/example.org."
    );
    let stale = store.preview(&bytes).unwrap();
    store
        .publish_preview(preview, || Ok(()), |_| Ok(()))
        .unwrap();
    assert!(store.publish_preview(stale, || Ok(()), |_| Ok(())).is_err());
    assert_eq!(answer(&old, "192.0.2.200").as_deref(), Some("192.0.2.3"));
    assert_eq!(
        answer(&store.snapshot(), "192.0.2.200").as_deref(),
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
        answer(&store.snapshot(), "192.0.2.200").as_deref(),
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
        preview.changes()[0].confirmation_name(),
        "narrow/example.org."
    );
}
