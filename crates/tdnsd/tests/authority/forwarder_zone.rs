//! Native forwarder overlays on the same controlled advanced routes and clients.
use super::*;
use serde_json::Value;

const APEX: &str = "lab.example.com.";
const EXACT: &str = "x.lab.example.com.";
const SIBLING: &str = "y.lab.example.com.";
const NESTED: &str = "ns.home.lab.example.com.";

struct Peers {
    fixture: Fixture,
    catch_all: UdpSocket,
    wildcard: UdpSocket,
    exact: UdpSocket,
    blue: [UdpSocket; 2],
    green: [UdpSocket; 2],
}

#[derive(Clone, Copy)]
struct View {
    index: usize,
    client: &'static str,
    source: &'static str,
}

const BROAD: View = View {
    index: 0,
    client: "127.0.0.1:0",
    source: "127.0.0.21",
};
const NARROW: View = View {
    index: 1,
    client: "127.0.0.2:0",
    source: "127.0.0.22",
};

impl Peers {
    fn new(reverse: bool) -> Self {
        let peers = Self {
            fixture: Fixture::new(),
            catch_all: socket(),
            wildcard: socket(),
            exact: socket(),
            blue: [socket(), socket()],
            green: [socket(), socket()],
        };
        let view = |clients: &str, v: View| {
            let target = |peer: &UdpSocket| {
                json!({
                    "mode":"udp", "address":peer.local_addr().unwrap().to_string(),
                    "source":v.source, "validate":false
                })
            };
            let mut rules = vec![
                json!({"domains":["*.lab.example.com"],"target":target(&peers.wildcard)}),
                json!({"domains":["x.lab.example.com"],"target":target(&peers.exact)}),
            ];
            let mut forwarders = vec![
                json!({"name":"blue","target":target(&peers.blue[v.index])}),
                json!({"name":"green","target":target(&peers.green[v.index])}),
            ];
            if v.index == BROAD.index {
                rules.push(json!({"domains":["*"],"target":target(&peers.catch_all)}));
                // A reference valid in only one view must fail publication.
                forwarders.push(json!({"name":"partial","target":target(&peers.blue[v.index])}));
            }
            if reverse {
                rules.reverse();
                forwarders.reverse();
            }
            json!({"clients":clients,"default":target(&peers.fixture.peer),"rules":rules,"forwarders":forwarders})
        };
        let mut views = [view("127.0.0.0/30", BROAD), view("127.0.0.2/32", NARROW)];
        if reverse {
            views.reverse();
        }
        fs::write(
            peers.fixture.dir.join("resolver.json"),
            json!({"views":views}).to_string(),
        )
        .unwrap();
        peers
    }

    fn candidate(&self, generation: u64, zones: Vec<Value>) {
        let config = json!({"generation":generation, "zones":zones});
        fs::write(self.fixture.dir.join("candidate.json"), config.to_string()).unwrap();
    }

    fn overlay(&self, generation: u64, route: &str, address: &str) {
        self.candidate(
            generation,
            vec![
                json!({"origin":APEX, "serial":generation, "forwarder":route, "records":[
                    {"name":WWW,"type":"A","value":address,"ttl":60},
                    {"name":SIBLING,"type":"TXT","value":"local TXT only","ttl":60}
                ]}),
                json!({"origin":"home.lab.example.com.", "serial":1, "primary":NESTED, "records":[
                    {"name":NESTED,"type":"A","value":"192.0.2.44","ttl":60}
                ]}),
            ],
        );
    }

    fn quiet(&self) {
        // Check all peer queues together after the warm queries finish.
        thread::sleep(Duration::from_millis(75));
        for peer in [
            &self.fixture.peer,
            &self.catch_all,
            &self.wildcard,
            &self.exact,
        ]
        .into_iter()
        .chain(&self.blue)
        .chain(&self.green)
        {
            peer.set_nonblocking(true).unwrap();
            let result = peer.recv_from(&mut [0; 4096]);
            peer.set_nonblocking(false).unwrap();
            assert_eq!(result.unwrap_err().kind(), ErrorKind::WouldBlock);
        }
    }
}

fn send(server: &Daemon, client: &str, id: u16, owner: &str, rd: bool) -> UdpSocket {
    let socket = UdpSocket::bind(client).unwrap();
    socket.set_read_timeout(Some(WAIT)).unwrap();
    socket.connect(server.addr).unwrap();
    let mut msg = query(id, owner);
    msg.metadata.recursion_desired = rd;
    socket.send(&msg.to_vec().unwrap()).unwrap();
    socket
}

fn answered(server: &Daemon, view: View, name: &str, id: u16, local: Option<A>) {
    let client = send(server, view.client, id, name, true);
    check(
        receive(&client).0,
        id,
        name,
        local.is_some(),
        local.unwrap_or(UPSTREAM),
    );
}

// Attribute by destination socket and source IP. The answer data are identical
// across peers and deliberately cannot identify a route or cache partition.
fn cold_then_warm(server: &Daemon, view: View, name: &str, peer: &UdpSocket) -> Vec<u8> {
    let client = send(server, view.client, 70, name, true);
    let held = hold(peer, name);
    assert_eq!(held.1.ip().to_string(), view.source);
    release(peer, held);
    let mut bytes = vec![0; 4096];
    let len = client.recv(&mut bytes).unwrap();
    bytes.truncate(len);
    check(
        Message::from_vec(&bytes).unwrap(),
        70,
        name,
        false,
        UPSTREAM,
    );
    answered(server, view, name, 71, None);
    bytes
}

#[test]
fn q033_native_zone_precedes_advanced_rules_in_both_orders_and_views() {
    for reverse in [false, true] {
        let p = Peers::new(reverse);
        p.candidate(1, vec![]);
        let server = p.fixture.start(true);
        // Positive controls for every advanced route, including the default.
        cold_then_warm(&server, BROAD, APEX, &p.catch_all);
        cold_then_warm(&server, BROAD, SIBLING, &p.wildcard);
        cold_then_warm(&server, BROAD, EXACT, &p.exact);
        cold_then_warm(&server, BROAD, WWW, &p.wildcard);
        cold_then_warm(&server, NARROW, APEX, &p.fixture.peer);
        cold_then_warm(&server, NARROW, EXACT, &p.exact);
        p.quiet();

        p.overlay(2, "blue", "192.0.2.2");
        server.reload("tdnsd: authority published 2");
        for view in if reverse {
            [NARROW, BROAD]
        } else {
            [BROAD, NARROW]
        } {
            // SIBLING exists but lacks A. APEX has no synthetic SOA or NS.
            for owner in [APEX, EXACT, SIBLING] {
                cold_then_warm(&server, view, owner, &p.blue[view.index]);
            }
            answered(&server, view, WWW, 72, Some(LOCAL));
            answered(&server, view, NESTED, 73, Some(A::new(192, 0, 2, 44)));
        }
        // Missing apex metadata cannot be substituted by primary-zone defaults.
        for kind in [RecordType::NS, RecordType::SOA] {
            let mut msg = query(73, APEX);
            msg.metadata.recursion_desired = false;
            msg.queries[0].query_type = kind;
            let client = socket();
            client.connect(server.addr).unwrap();
            client.send(&msg.to_vec().unwrap()).unwrap();
            let response = receive(&client).0;
            assert_eq!(response.queries, msg.queries);
            assert_eq!(response.metadata.response_code, ResponseCode::Refused);
        }
        // Neither the warm named route nor any fallback is available here.
        for (client, rd, ra) in [(BROAD.client, false, true), ("127.0.0.5:0", true, false)] {
            for owner in [EXACT, "cold.lab.example.com."] {
                let reply = receive(&send(&server, client, 74, owner, rd)).0;
                assert_eq!(reply.metadata.response_code, ResponseCode::Refused);
                assert_eq!(reply.metadata.recursion_desired, rd);
                assert_eq!(reply.metadata.recursion_available, ra);
                assert!(reply.answers.is_empty());
            }
            let local = receive(&send(&server, client, 75, WWW, rd)).0;
            assert!(local.metadata.authoritative);
            assert_eq!(local.metadata.recursion_desired, rd);
            assert_eq!(local.metadata.recursion_available, ra);
            assert_eq!(local.answers[0].data, RData::A(LOCAL));
        }
        p.quiet();
    }
}

#[test]
fn q024_reload_distinguishes_equal_answer_routes_from_local_edits() {
    let p = Peers::new(false);
    p.overlay(1, "blue", "192.0.2.2");
    let server = p.fixture.start(true);
    let views = [BROAD, NARROW];
    let blue = views.map(|v| cold_then_warm(&server, v, EXACT, &p.blue[v.index]));
    let replay = |address| {
        for v in views {
            answered(&server, v, EXACT, 75, None);
            answered(&server, v, WWW, 76, Some(address));
            answered(&server, v, NESTED, 77, Some(A::new(192, 0, 2, 44)));
        }
        p.quiet();
    };
    replay(LOCAL);
    server.reload("tdnsd: authority published 1");
    replay(LOCAL);

    p.overlay(2, "green", "192.0.2.2");
    server.reload("tdnsd: authority published 2");
    for v in views {
        let green = cold_then_warm(&server, v, EXACT, &p.green[v.index]);
        assert_eq!(blue[v.index], green);
    }
    replay(LOCAL);
    p.overlay(3, "green", "192.0.2.3");
    server.reload("tdnsd: authority published 3");
    let changed = A::new(192, 0, 2, 3);
    replay(changed);

    let active = p.fixture.dir.join("state/authority.json");
    let before = fs::read(&active).unwrap();
    p.overlay(4, "partial", "192.0.2.4");
    server.reload(
        "tdnsd: authority reload failed: forwarder unavailable in one or more resolver views",
    );
    assert_eq!(fs::read(active).unwrap(), before);
    replay(changed);
    for v in views {
        cold_then_warm(&server, v, "fresh.lab.example.com.", &p.green[v.index]);
    }
    drop(server);
    let restored = p.fixture.start(false);
    for v in views {
        answered(&restored, v, WWW, 78, Some(changed));
        cold_then_warm(&restored, v, EXACT, &p.green[v.index]);
    }
    p.quiet();
}

#[test]
fn special_zones_require_an_admitted_recursive_query_and_respect_specific_overrides() {
    let p = Peers::new(false);
    let path = p.fixture.dir.join("resolver.json");
    let mut resolver: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    // Broad view has a catch-all. Narrow view has an explicit local exception.
    resolver["views"][1]["rules"][1]["domains"] = json!(["router.home.arpa"]);
    fs::write(&path, resolver.to_string()).unwrap();
    let publish = |generation: u64, enabled: bool, zones: Vec<Value>| {
        let config =
            json!({"generation":generation, "locally_served_zones":enabled, "zones":zones});
        fs::write(p.fixture.dir.join("candidate.json"), config.to_string()).unwrap();
    };
    publish(1, false, vec![]);
    let server = p.fixture.start(true);
    cold_then_warm(&server, BROAD, "router.home.arpa.", &p.catch_all);

    publish(2, true, vec![]);
    server.reload("tdnsd: authority published 2");
    let local = |owner: &str, expected: A| {
        let msg = receive(&send(&server, BROAD.client, 90, owner, true)).0;
        assert_eq!(msg.metadata.response_code, ResponseCode::NoError);
        assert!(msg.metadata.authoritative && msg.metadata.recursion_available);
        assert_eq!(msg.answers[0].data, RData::A(expected));
    };
    local("LOCALHOST.", A::new(127, 0, 0, 1));
    cold_then_warm(&server, NARROW, "router.home.arpa.", &p.exact);
    for owner in ["router.home.arpa.", "private.invalid.", "host.local."] {
        let reply = receive(&send(&server, BROAD.client, 91, owner, true)).0;
        assert!(reply.metadata.authoritative);
        assert_eq!(reply.metadata.response_code, ResponseCode::NXDomain);
        assert_eq!(reply.authorities[0].record_type(), RecordType::SOA);
    }
    for (client, rd) in [(BROAD.client, false), ("127.0.0.5:0", true)] {
        let reply = receive(&send(&server, client, 92, "localhost.", rd)).0;
        assert_eq!(reply.metadata.response_code, ResponseCode::Refused);
        assert!(!reply.metadata.authoritative);
    }
    let root = json!({"origin":".","serial":1,"forwarder":"blue","records":[]});
    publish(3, true, vec![root.clone()]);
    server.reload("tdnsd: authority published 3");
    local("localhost.", A::new(127, 0, 0, 1));
    cold_then_warm(&server, BROAD, "notlocalhost.", &p.blue[0]);
    let custom = json!({"origin":"home.arpa.","serial":1,"primary":"ns.home.arpa.","records":[
        {"name":"router.home.arpa.","type":"A","value":"192.0.2.77","ttl":60}
    ]});
    publish(4, true, vec![root, custom]);
    server.reload("tdnsd: authority published 4");
    local("router.home.arpa.", A::new(192, 0, 2, 77));
    p.quiet();
}

#[test]
fn q034_old_inflight_answer_cannot_replace_the_new_named_route() {
    let peers = Peers::new(false);
    peers.overlay(1, "blue", "192.0.2.2");
    let server = peers.fixture.start(true);
    let first = send(&server, BROAD.client, 83, EXACT, true);
    let (mut original, source) = hold(&peers.blue[0], EXACT);
    peers.overlay(2, "green", "192.0.2.2");
    server.reload("tdnsd: authority published 2");
    // A coalesced lookup or a lookup on the old backend cannot satisfy this.
    cold_then_warm(&server, BROAD, EXACT, &peers.green[0]);

    let old_address = A::new(192, 0, 2, 88);
    original.metadata.message_type = MessageType::Response;
    original.metadata.recursion_available = true;
    original.add_answer(Record::from_rdata(
        original.queries[0].name.clone(),
        60,
        RData::A(old_address),
    ));
    peers.blue[0]
        .send_to(&original.to_vec().unwrap(), source)
        .unwrap();
    check(receive(&first).0, 83, EXACT, false, old_address);
    answered(&server, BROAD, EXACT, 84, None);
    peers.quiet();
}
