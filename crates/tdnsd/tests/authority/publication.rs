//! S06-PUBLISH-002. The local manifest carries ownership explicitly. A rejected
//! collision must not publish the neighbouring member's valid edits either.
use super::*;
use hickory_proto::rr::rdata::CNAME;
use serde_json::Value;

const CATALOGUE: &str = "catalog.example.com.";

#[derive(Clone, Copy)]
struct Zone {
    origin: &'static str,
    serial: u32,
    target: &'static str,
    address: A,
}

const INDEPENDENT: Zone = Zone {
    origin: "lab.example.com.",
    serial: 100,
    target: "host.lab.example.com.",
    address: LOCAL,
};
const MEMBER: Zone = Zone {
    origin: "other.example.com.",
    serial: 200,
    target: "a.other.example.com.",
    address: A::new(192, 0, 2, 3),
};
const REFRESHED: Zone = Zone {
    serial: 201,
    target: "b.other.example.com.",
    address: A::new(192, 0, 2, 4),
    ..MEMBER
};

impl Zone {
    fn manifest(self, owned: bool) -> Value {
        let mut zone = json!({
            "origin":self.origin, "primary":format!("ns.{}", self.origin), "serial":self.serial,
            "records":[
                {"name":format!("alias.{}", self.origin),"type":"CNAME","value":self.target,"ttl":60},
                {"name":self.target,"type":"A","value":self.address.to_string(),"ttl":60}
            ]
        });
        if owned {
            zone["catalogue"] = json!(CATALOGUE);
        }
        zone
    }

    fn observe(self, daemon: &Daemon, id: u16, zone: &Value) -> Value {
        let alias = query(id, &format!("alias.{}", self.origin));
        let target = Name::from_ascii(self.target).unwrap();
        let answers = both(daemon, &alias);
        for reply in &answers {
            assert!(reply.metadata.authoritative);
            assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
            assert_eq!(reply.answers.len(), 2);
            assert_eq!(reply.answers[0].name, alias.queries[0].name);
            assert_eq!(reply.answers[0].data, RData::CNAME(CNAME(target.clone())));
            assert_eq!(reply.answers[1].name, target);
            assert_eq!(reply.answers[1].data, RData::A(self.address));
            assert!(reply.answers.iter().all(|rr| rr.ttl == 60));
        }
        let mut soa = query(id + 1, self.origin);
        soa.queries[0].query_type = RecordType::SOA;
        let versions = both(daemon, &soa);
        for reply in &versions {
            assert!(reply.metadata.authoritative);
            assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
            assert_eq!(reply.answers.len(), 1);
            let record = &reply.answers[0];
            assert_eq!(record.name, soa.queries[0].name);
            assert_eq!(record.ttl, 300);
            assert!(matches!(&record.data, RData::SOA(data) if data.serial == self.serial));
        }
        let alias = &answers[0].answers[0];
        let address = &answers[0].answers[1];
        let apex = &versions[0].answers[0];
        let RData::SOA(data) = &apex.data else {
            unreachable!()
        };
        json!({
            "name":apex.name.to_ascii(), "serial":data.serial,
            "alias":alias.name.to_ascii(), "target":address.name.to_ascii(),
            "address":address.data.to_string(), "ttl":address.ttl,
            "catalog":zone.get("catalogue")
        })
    }
}

fn both(daemon: &Daemon, request: &Message) -> [Message; 2] {
    let replies = [
        receive(&daemon.send_query(request)).0,
        daemon.tcp_query(request),
    ];
    for reply in &replies {
        assert_eq!(reply.metadata.id, request.metadata.id);
        assert_eq!(reply.metadata.message_type, MessageType::Response);
        assert_eq!(reply.queries, request.queries);
        assert_eq!(
            reply.metadata.recursion_desired,
            request.metadata.recursion_desired
        );
        assert!(reply.metadata.recursion_available && !reply.metadata.truncation);
        assert!(
            reply
                .answers
                .iter()
                .all(|rr| rr.dns_class == request.queries[0].query_class())
        );
    }
    replies
}

fn manifest(generation: u64, member: Option<Zone>) -> Value {
    let mut zones = vec![INDEPENDENT.manifest(false)];
    if let Some(zone) = member {
        zones.push(zone.manifest(true));
    }
    json!({"generation":generation, "zones":zones})
}

#[test]
fn q034_catalogue_conflict_refresh_and_removal_preserve_independent_owner() {
    let fixture = Fixture::new();
    let candidate = fixture.dir.join("candidate.json");
    let committed = fixture.dir.join("state/authority.json");
    let stage = |config: Value| {
        let next = fixture.dir.join("next.json");
        fs::write(&next, config.to_string()).unwrap();
        fs::rename(next, &candidate).unwrap();
    };
    // Observe after each reload acknowledgement, with no writer running between
    // the separate DNS queries. Compare the entire export, including ownership.
    let verify = |daemon: &Daemon, step: &str, generation, member: Option<Zone>| {
        let bytes = fs::read(&committed).unwrap();
        assert_eq!(
            bytes,
            serde_json::to_vec(&manifest(generation, member)).unwrap()
        );
        let state: Value = serde_json::from_slice(&bytes).unwrap();
        let mut zones = vec![INDEPENDENT.observe(daemon, 42001, &state["zones"][0])];
        if let Some(zone) = member {
            zones.push(zone.observe(daemon, 42003, &state["zones"][1]));
        } else {
            let mut absent = query(42005, "alias.other.example.com.");
            absent.metadata.recursion_desired = false;
            for reply in both(daemon, &absent) {
                assert_eq!(reply.metadata.response_code, ResponseCode::Refused);
                assert!(!reply.metadata.authoritative && reply.answers.is_empty());
            }
        }
        quiet(&fixture.peer);
        assert_eq!(fs::read(&committed).unwrap(), bytes);
        let row = json!({
            "case_id":"S06-PUBLISH-002", "step":step,
            "generation":state["generation"], "zones":zones
        });
        println!("S06-PUBLISH-OBS {row}");
    };

    stage(manifest(1, None));
    let daemon = fixture.start(true);
    // Confirm the same upstream socket can observe an eligible miss.
    let control = "outside.example.com.";
    let cold = daemon.send(42000, control);
    release(&fixture.peer, hold(&fixture.peer, control));
    check(receive(&cold).0, 42000, control, false, UPSTREAM);
    verify(&daemon, "independent", 1, None);

    stage(manifest(2, Some(MEMBER)));
    daemon.reload("tdnsd: authority published 2");
    verify(&daemon, "add", 2, Some(MEMBER));

    let mut conflict = manifest(3, Some(REFRESHED));
    conflict["zones"]
        .as_array_mut()
        .unwrap()
        .push(INDEPENDENT.manifest(true));
    stage(conflict);
    daemon.reload(
        "tdnsd: authority reload failed: duplicate or wildcard zone (serving generation 2)",
    );
    verify(&daemon, "duplicate", 2, Some(MEMBER));
    drop(daemon);
    let restored = fixture.start(false);
    verify(&restored, "restart", 2, Some(MEMBER));
    drop(restored);

    stage(manifest(2, Some(MEMBER)));
    let daemon = fixture.start(true);
    // Change only the owner tag in an otherwise identical successor.
    let mut takeover = manifest(3, Some(MEMBER));
    takeover["zones"][0]["catalogue"] = json!(CATALOGUE);
    stage(takeover);
    daemon.reload("tdnsd: authority reload failed: zone owner changed (serving generation 2)");
    verify(&daemon, "takeover", 2, Some(MEMBER));

    stage(manifest(3, Some(REFRESHED)));
    daemon.reload("tdnsd: authority published 3");
    verify(&daemon, "refresh", 3, Some(REFRESHED));
    drop(daemon);
    let restored = fixture.start(false);
    verify(&restored, "restart-refreshed", 3, Some(REFRESHED));
    drop(restored);

    let daemon = fixture.start(true);
    stage(manifest(4, None));
    daemon.reload("tdnsd: authority published 4");
    verify(&daemon, "drop-neighbour", 4, None);
    daemon.reload("tdnsd: authority published 4");
    verify(&daemon, "replay", 4, None);
    drop(daemon);

    fs::remove_file(candidate).unwrap();
    let restored = fixture.start(false);
    verify(&restored, "restart-removed", 4, None);
}
