//! S06-REFERRAL-001. A local cut and a matching view must agree on the child.
use super::*;
use hickory_proto::rr::rdata::{
    NS,
    opt::{ClientSubnet, EdnsCode, EdnsOption},
};
use std::net::{IpAddr, Ipv4Addr};

const CUT: &str = "child.lab.example.com.";
const NS_NAME: &str = "ns.child.lab.example.com.";
const HOST: &str = "x.child.lab.example.com.";
const OTHER: &str = "y.child.lab.example.com.";
const GLUE: A = A::new(127, 0, 0, 19);

fn candidate(f: &Fixture, generation: u64, glue: Option<A>) {
    let mut records = vec![json!({"name":CUT, "type":"NS", "value":NS_NAME, "ttl":60})];
    if let Some(ip) = glue {
        records.push(json!({"name":NS_NAME, "type":"A", "value":ip.to_string(), "ttl":60}));
    }
    let manifest = json!({"generation":generation, "zones":[{
        "origin":"lab.example.com.", "primary":"ns.lab.example.com.",
        "serial":generation, "records":records
    }]});
    fs::write(f.dir.join("candidate.json"), manifest.to_string()).unwrap();
}

fn send(server: &Daemon, ip: u8, id: u16, rd: bool) -> UdpSocket {
    let client = UdpSocket::bind(SocketAddr::from(([127, 0, 0, ip], 0))).unwrap();
    client.set_read_timeout(Some(WAIT)).unwrap();
    client.connect(server.addr).unwrap();
    let mut msg = query(id, HOST);
    msg.metadata.recursion_desired = rd;
    client.send(&msg.to_vec().unwrap()).unwrap();
    client
}

fn referral(server: &Daemon, ip: u8, rd: bool, ra: bool, glue: Option<A>) {
    let msg = receive(&send(server, ip, 100, rd)).0;
    assert_eq!(msg.metadata.id, 100);
    assert_eq!(msg.metadata.response_code, ResponseCode::NoError);
    assert_eq!(msg.metadata.recursion_desired, rd);
    assert_eq!(msg.metadata.recursion_available, ra);
    assert!(!msg.metadata.authoritative && msg.answers.is_empty());
    assert_eq!(msg.queries, query(100, HOST).queries);
    let ns = Name::from_ascii(NS_NAME).unwrap();
    assert_eq!(
        msg.authorities,
        [Record::from_rdata(
            Name::from_ascii(CUT).unwrap(),
            60,
            RData::NS(NS(ns.clone()))
        )]
    );
    let expected: Vec<_> = glue
        .into_iter()
        .map(|a| Record::from_rdata(ns.clone(), 60, RData::A(a)))
        .collect();
    assert_eq!(msg.additionals, expected);
}

fn respond(peer: &UdpSocket, name: &str, address: A, authoritative: bool) {
    let (mut msg, source) = receive(peer);
    assert!(source.ip().is_loopback());
    assert_eq!(msg.metadata.message_type, MessageType::Query);
    assert!(!msg.metadata.recursion_desired);
    assert_eq!(msg.queries, query(0, name).queries);
    msg.metadata.message_type = MessageType::Response;
    msg.metadata.authoritative = authoritative;
    // The local resolver must not copy a peer's AD assertion.
    msg.metadata.authentic_data = true;
    msg.add_answer(Record::from_rdata(
        msg.queries[0].name.clone(),
        60,
        RData::A(address),
    ));
    peer.send_to(&msg.to_vec().unwrap(), source).unwrap();
}

#[test]
fn child_rejects_unsolicited_peer_ecs_without_poisoning_other_queries() {
    let f = Fixture::new();
    let peer = UdpSocket::bind((GLUE.0, 0)).unwrap();
    peer.set_read_timeout(Some(WAIT)).unwrap();
    let config = json!({"views":[{
        "clients":"127.0.0.1/32",
        "default":{"mode":"udp", "address":f.peer.local_addr().unwrap(), "validate":false},
        "delegations":[{"zone":CUT, "address":peer.local_addr().unwrap(), "validate":false}]
    }]});
    fs::write(f.dir.join("resolver.json"), config.to_string()).unwrap();
    candidate(&f, 1, Some(GLUE));
    let server = f.start(true);

    let client = send(&server, 1, 42010, true);
    let (mut request, source) = receive(&peer);
    assert_eq!(request.queries, query(42010, HOST).queries);
    assert!(
        request
            .edns
            .as_ref()
            .is_none_or(|edns| edns.options().get(EdnsCode::Subnet).is_none())
    );
    request.metadata.message_type = MessageType::Response;
    request.metadata.authoritative = true;
    request.add_answer(Record::from_rdata(
        request.queries[0].name.clone(),
        60,
        RData::A(A::new(192, 0, 2, 10)),
    ));
    let edns = request.edns.get_or_insert_with(Edns::new);
    edns.options_mut()
        .insert(EdnsOption::Subnet(ClientSubnet::new(
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)),
            24,
            24,
        )));
    peer.send_to(&request.to_vec().unwrap(), source).unwrap();
    let rejected = receive(&client).0;
    assert_eq!(rejected.metadata.response_code, ResponseCode::ServFail);
    assert!(rejected.answers.is_empty());

    let other = server.send_query(&query(42011, OTHER));
    respond(&peer, OTHER, A::new(192, 0, 2, 20), true);
    let fresh = receive(&other).0;
    assert_eq!(fresh.metadata.response_code, ResponseCode::NoError);
    assert_eq!(fresh.answers[0].data, RData::A(A::new(192, 0, 2, 20)));
    quiet(&f.peer);
}

#[test]
fn child_completion_obeys_view_permission_and_current_glue() {
    let f = Fixture::new();
    let rule = socket();
    let child = || {
        let peer = UdpSocket::bind((GLUE.0, 0)).unwrap();
        peer.set_read_timeout(Some(WAIT)).unwrap();
        peer
    };
    let broad = child();
    let narrow = child();
    let target = |peer: &UdpSocket| {
        let address = peer.local_addr().unwrap();
        json!({"mode":"udp", "address":address, "validate":false})
    };
    let view = |clients: &str, zone: &str, peer: &UdpSocket| {
        json!({
            "clients":clients, "default":target(&f.peer),
            "rules":[{"domains":["x.child.lab.example.com"], "target":target(&rule)}],
            "delegations":[{"zone":zone, "address":peer.local_addr().unwrap(), "validate":false}]
        })
    };
    let config = json!({"views":[
        view("127.0.0.0/30", CUT, &broad),
        view("127.0.0.2/32", CUT, &narrow),
        view("127.0.0.3/32", "other.lab.example.com.", &narrow)
    ]});
    fs::write(f.dir.join("resolver.json"), config.to_string()).unwrap();

    // Warm both alternate routes before introducing a local delegation.
    f.candidate(1, "other.example.com.", "192.0.2.3");
    let server = f.start(true);
    for (peer, name) in [(&rule, HOST), (&f.peer, OTHER)] {
        let client = server.send(101, name);
        release(peer, hold(peer, name));
        check(receive(&client).0, 101, name, false, UPSTREAM);
    }
    candidate(&f, 2, Some(GLUE));
    server.reload("tdnsd: authority published 2");
    let views = [
        (1, &broad, A::new(192, 0, 2, 7)),
        (2, &narrow, A::new(192, 0, 2, 8)),
    ];
    // Both clients have the same query ID and question. A shared lookup or
    // cache entry across these views would leave one child without a request.
    let clients = views.map(|(ip, _, _)| send(&server, ip, 102, true));
    for (client, (_, peer, answer)) in clients.into_iter().zip(views) {
        respond(peer, HOST, answer, true);
        let reply = receive(&client).0;
        assert!(!reply.metadata.authentic_data);
        check(reply, 102, HOST, false, answer);
    }
    // Same owner, glue IP and question, different ports and cached answers.
    for (ip, _, answer) in views {
        check(
            receive(&send(&server, ip, 103, true)).0,
            103,
            HOST,
            false,
            answer,
        );
        referral(&server, ip, false, false, Some(GLUE));
    }
    referral(&server, 3, true, true, Some(GLUE)); // Different cut in the narrowest view.
    referral(&server, 4, true, false, Some(GLUE)); // Recursion denied.

    // The parent still owns DS at the cut. UDP ANY remains truncated locally.
    let mut ds = query(105, CUT);
    ds.queries[0].query_type = RecordType::DS;
    let local = server.tcp_query(&ds);
    assert!(local.metadata.authoritative && local.answers.is_empty());
    assert_eq!(local.metadata.response_code, ResponseCode::NoError);
    assert_eq!(local.authorities[0].record_type(), RecordType::SOA);
    let mut any = query(106, HOST);
    any.queries[0].query_type = RecordType::ANY;
    let truncated = receive(&server.send_query(&any)).0;
    assert!(truncated.metadata.truncation && truncated.answers.is_empty());
    assert_eq!(truncated.metadata.response_code, ResponseCode::NoError);

    // The default route has a warm answer to this exact question. It must
    // remain inaccessible when the selected child is not authoritative.
    let client = server.send(104, OTHER);
    respond(&broad, OTHER, UPSTREAM, false);
    let failed = receive(&client).0;
    assert_eq!(failed.metadata.id, 104);
    assert_eq!(failed.metadata.response_code, ResponseCode::ServFail);
    assert!(failed.answers.is_empty());

    // Removing the binding at publication also suppresses cached completion.
    for (generation, glue) in [(3, Some(A::new(127, 0, 0, 18))), (4, None)] {
        candidate(&f, generation, glue);
        server.reload(&format!("tdnsd: authority published {generation}"));
        referral(&server, 1, true, true, glue);
    }
    // Restoring identical glue must not revive the generation 2 cache entry.
    candidate(&f, 5, Some(GLUE));
    server.reload("tdnsd: authority published 5");
    let updated = A::new(192, 0, 2, 9);
    let mut ask = query(107, HOST);
    ask.metadata.authentic_data = true;
    let client = server.send_query(&ask);
    respond(&broad, HOST, updated, true);
    let reply = receive(&client).0;
    assert!(!reply.metadata.authentic_data);
    check(reply, 107, HOST, false, updated);
    for peer in [&f.peer, &rule, &broad, &narrow] {
        quiet(peer);
    }
}
