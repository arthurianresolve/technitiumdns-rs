//! Q035. Legacy queries with RD clear, no OPT and no delegation signalling.
//! Numeric assignments follow draft-ietf-deleg-13 and the temporary IANA entries.
//! Exercise S06-DELEG-001 preservation and S06-DELEG-002 referral behaviour.
use super::*;
use hickory_proto::rr::rdata::{NS, NULL, SOA};
use serde_json::Value;
use std::fmt::Write as _;

const APEX: &str = "lab.example.com.";
const CHILD: &str = "child.lab.example.com.";
const SERVER: &str = "ns.child.lab.example.com.";
const PRIMARY: &str = "ns.lab.example.com.";
const DELEG: u16 = 61_440;
const PARAM: u16 = 54;
const OTHER: u16 = 65_003;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Ns,
    Mixed,
    NsDs,
    MixedDs,
    Deleg,
    Param,
    Opaque,
}

impl Phase {
    fn has_ns(self) -> bool {
        matches!(self, Self::Ns | Self::Mixed | Self::NsDs | Self::MixedDs)
    }

    fn has_ds(self) -> bool {
        matches!(self, Self::NsDs | Self::MixedDs)
    }

    fn has(self, code: u16) -> bool {
        match self {
            Self::Mixed | Self::MixedDs => matches!(code, DELEG | PARAM),
            Self::Deleg => code == DELEG,
            Self::Param => code == PARAM,
            Self::Opaque => matches!(code, DELEG | PARAM | OTHER),
            _ => false,
        }
    }

    fn manifest(self) -> Vec<u8> {
        let mut records = vec![];
        if self.has_ns() {
            records.push(json!({"name":CHILD,"type":"NS","ttl":60,"value":SERVER}));
            records.push(json!({"name":SERVER,"type":"A","ttl":60,"value":"192.0.2.5"}));
        }
        if self.has_ds() {
            records.push(json!({"name":CHILD,"type":"DS","ttl":60,
                                "value":format!("1234 15 2 {}", "ab".repeat(32))}));
        }
        for (code, ty, ttl, value) in [
            (DELEG, "DELEG", 71, "ff780003c00c00"),
            (PARAM, "DELEGPARAM", 72, "00ab00"),
            (OTHER, "TYPE65003", 73, "c00c33"),
        ] {
            if self.has(code) {
                records.push(json!({"name":CHILD,"type":ty,"ttl":ttl,"value":value}));
            }
        }
        serde_json::to_vec(&json!({"generation":1 + self as u16,"zones":[{
            "origin":APEX,"primary":PRIMARY,"serial":100 + self as u16,"records":records
        }]}))
        .unwrap()
    }
}

fn name(owner: &str) -> Name {
    Name::from_ascii(owner).unwrap()
}

// Build the expected RDATA independently of the manifest loader. In particular,
// the two bytes c0 0c stay literal, even if they look like a compression pointer.
fn literal(code: u16, ttl: u32, bytes: &[u8]) -> Record {
    Record::from_rdata(
        name(CHILD),
        ttl,
        RData::Unknown {
            code: RecordType::from(code),
            rdata: NULL::with(bytes.to_vec()),
        },
    )
}

fn soa(phase: Phase) -> Record {
    Record::from_rdata(
        name(APEX),
        300,
        RData::SOA(SOA::new(
            name(PRIMARY),
            name("hostmaster.lab.example.com."),
            100 + phase as u32,
            14400,
            3600,
            604800,
            300,
        )),
    )
}

fn expected(request: &Message, phase: Phase) -> Message {
    let kind = request.queries[0].query_type();
    let mut reply = request.clone();
    reply.metadata.message_type = MessageType::Response;
    if phase.has_ns() && kind != RecordType::DS {
        reply.authorities.push(Record::from_rdata(
            name(CHILD),
            60,
            RData::NS(NS(name(SERVER))),
        ));
        reply.additionals.push(Record::from_rdata(
            name(SERVER),
            60,
            RData::A(A::new(192, 0, 2, 5)),
        ));
        return reply;
    }
    reply.metadata.authoritative = true;
    reply.metadata.recursion_available = true;
    match kind {
        RecordType::DS if phase.has_ds() => {
            let mut ds = vec![0x04, 0xd2, 15, 2];
            ds.extend([0xab; 32]);
            reply.add_answer(literal(43, 60, &ds));
        }
        RecordType::Unknown(code) if phase.has(code) => {
            reply.add_answer(match code {
                DELEG => literal(code, 71, &[0xff, 0x78, 0, 3, 0xc0, 0x0c, 0]),
                PARAM => literal(code, 72, &[0, 0xab, 0]),
                OTHER => literal(code, 73, &[0xc0, 0x0c, 0x33]),
                _ => unreachable!(),
            });
        }
        _ => {
            // The child exists. Its nameserver name does not exist without glue.
            if request.queries[0].name == name(SERVER) {
                reply.metadata.response_code = ResponseCode::NXDomain;
            }
            reply.authorities.push(soa(phase));
        }
    }
    reply
}

fn hex(bytes: &[u8]) -> String {
    let mut result = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(result, "{b:02x}").unwrap();
    }
    result
}

fn persisted_opaque(zone: &Value) -> Vec<Value> {
    let mut entries = Vec::new();
    for rr in zone["records"].as_array().unwrap() {
        let code = match rr["type"].as_str().unwrap() {
            "DELEG" => DELEG,
            "DELEGPARAM" => PARAM,
            "TYPE65003" => OTHER,
            _ => continue,
        };
        // Manifest records are IN. Verify the served class against the wire separately.
        entries.push(
            json!({"owner":rr["name"],"type":code,"class":1,"ttl":rr["ttl"],"rdata":rr["value"]}),
        );
    }
    entries.sort_by_key(|r| r["type"].as_u64().unwrap());
    entries
}

fn observe(f: &Fixture, daemon: &Daemon, phase: Phase, stage: &str) -> Vec<u8> {
    let bytes = fs::read(f.dir.join("state/authority.json")).unwrap();
    assert_eq!(bytes, phase.manifest());
    let saved: Value = serde_json::from_slice(&bytes).unwrap();
    let zone = &saved["zones"][0];
    let mut queries = Vec::new();
    let base = 42001 + 10 * phase as u16;
    // NS-only and mixed referrals are intentionally identical. An apex SOA
    // check distinguishes them even if a stale server still has the old cut.
    let mut probe = Message::new(base + 8, MessageType::Query, OpCode::Query);
    probe.add_query(Query::query(name(APEX), RecordType::SOA));
    let live = daemon.tcp_query(&probe);
    assert_eq!(live.metadata.id, base + 8);
    assert!(live.metadata.authoritative);
    assert_eq!(live.queries, probe.queries);
    assert_eq!(live.answers, [soa(phase)]);
    assert_eq!(live.answers[0].ttl, 300);

    for (index, (owner, code)) in [
        (CHILD, 2),
        (SERVER, 1),
        (CHILD, 43),
        (CHILD, DELEG),
        (CHILD, PARAM),
        (CHILD, OTHER),
    ]
    .into_iter()
    .enumerate()
    {
        let id = base + index as u16;
        let mut request = Message::new(id, MessageType::Query, OpCode::Query);
        request.add_query(Query::query(name(owner), RecordType::from(code)));
        let mut buf = [0; 4096];
        let count = daemon.send_query(&request).recv(&mut buf).unwrap();
        let udp = &buf[..count];
        // Record equality can ignore TTL. Compare encoded sections including TTL and class.
        let want = expected(&request, phase).to_vec().unwrap();
        let actual = Message::from_vec(udp).unwrap();
        assert_eq!(actual.to_vec().unwrap(), want, "{stage} UDP {id}");
        assert_eq!(
            daemon.tcp_query(&request).to_vec().unwrap(),
            want,
            "{stage} TCP {id}"
        );
        if phase == Phase::Mixed && code == 2 {
            let mut wrong = actual;
            wrong.authorities[0] = literal(DELEG, 71, &[0xff, 0x78, 0, 3, 0xc0, 0x0c, 0]);
            assert_ne!(wrong.to_vec().unwrap(), want);
        } else if phase == Phase::Opaque && code == DELEG {
            let mut wrong = actual;
            let RData::Unknown { rdata, .. } = &mut wrong.answers[0].data else {
                unreachable!()
            };
            rdata.anything[0] ^= 1;
            assert_ne!(wrong.to_vec().unwrap(), want);
        }
        queries.push(
            json!({"id":id,"query_hex":hex(&request.to_vec().unwrap()),"response_hex":hex(udp)}),
        );
    }
    // A at the opaque owner is NODATA, distinct from NXDOMAIN at its absent descendant.
    if !phase.has_ns() {
        let mut request = Message::new(base + 6, MessageType::Query, OpCode::Query);
        request.add_query(Query::query(name(CHILD), RecordType::A));
        let want = expected(&request, phase).to_vec().unwrap();
        assert_eq!(
            receive(&daemon.send_query(&request)).0.to_vec().unwrap(),
            want
        );
        assert_eq!(daemon.tcp_query(&request).to_vec().unwrap(), want);
    }
    quiet(&f.peer);
    let probe = format!("probe-{base}.example.net.");
    let client = daemon.send(base + 7, &probe);
    release(&f.peer, hold(&f.peer, &probe));
    check(receive(&client).0, base + 7, &probe, false, UPSTREAM);
    println!(
        "S06-DELEG-OBS {}",
        json!({"phase":phase as u16, "stage":stage, "serial":zone["serial"],
             "opaque":persisted_opaque(zone), "queries":queries})
    );
    bytes
}

#[test]
fn q035_legacy_delegation_survives_reload_export_import_and_restart() {
    let live = Fixture::new();
    let input = live.dir.join("candidate.json");
    fs::write(&input, Phase::Ns.manifest()).unwrap();
    let daemon = live.start(true);
    for phase in [
        Phase::Ns,
        Phase::Mixed,
        Phase::NsDs,
        Phase::MixedDs,
        Phase::Deleg,
        Phase::Param,
        Phase::Opaque,
    ] {
        if phase != Phase::Ns {
            fs::write(&input, phase.manifest()).unwrap();
            daemon.reload(&format!("tdnsd: authority published {}", 1 + phase as u16));
        }
        let export = observe(&live, &daemon, phase, "initial");
        let imported = Fixture::new();
        let copy = imported.dir.join("candidate.json");
        fs::write(&copy, export).unwrap();
        observe(&imported, &imported.start(true), phase, "imported");
        fs::remove_file(copy).unwrap();
        observe(&imported, &imported.start(false), phase, "reloaded");
    }
}
