// Appended to the existing forwarder fixture only in a disposable worktree.
#[test]
fn boundary_q034_durable_before_swap() {
    use hickory_proto::rr::rdata::NS;
    use std::os::unix::process::ExitStatusExt;

    let p = Peers::new(false);
    let active = p.fixture.dir.join("state/authority.json");
    let stage = |generation: u8, route: &str, host: u8| {
        p.candidate(
            generation.into(),
            vec![
                json!({"origin":APEX, "serial":generation, "forwarder":route,
                    "records":[{"name":WWW,"type":"A","value":format!("192.0.2.{host}"),"ttl":60}]}),
                json!({"origin":"parent.example.com.", "serial":generation, "primary":"ns.parent.example.com.",
                    "records":[
                        {"name":"cut.parent.example.com.","type":"NS","value":"ns.cut.parent.example.com.","ttl":60},
                        {"name":"ns.cut.parent.example.com.","type":"A","value":format!("127.0.0.{host}"),"ttl":60}
                    ]}),
            ],
        );
        fs::read(p.fixture.dir.join("candidate.json")).unwrap()
    };
    let observe = |server: &Daemon, serial: u32, host: u8, peers: &[UdpSocket; 2], name| {
        for v in [BROAD, NARROW] {
            answered(server, v, WWW, 95, Some(A::new(192, 0, 2, host)));
            cold_then_warm(server, v, name, &peers[v.index]);
            let referral = receive(&send(
                server,
                v.client,
                96,
                "x.cut.parent.example.com.",
                false,
            ))
            .0;
            let ns = Name::from_ascii("ns.cut.parent.example.com.").unwrap();
            assert!(referral.answers.is_empty() && !referral.metadata.authoritative);
            assert_eq!(referral.metadata.response_code, ResponseCode::NoError);
            assert_eq!(
                referral.authorities,
                [Record::from_rdata(
                    Name::from_ascii("cut.parent.example.com.").unwrap(),
                    60,
                    RData::NS(NS(ns.clone()))
                )]
            );
            assert_eq!(
                referral.additionals,
                [Record::from_rdata(
                    ns,
                    60,
                    RData::A(A::new(127, 0, 0, host))
                )]
            );
        }
        let mut question = query(97, "parent.example.com.");
        question.queries[0].query_type = RecordType::SOA;
        let reply = server.tcp_query(&question);
        assert!(reply.metadata.authoritative);
        assert_eq!(reply.answers.len(), 1);
        assert!(matches!(&reply.answers[0].data, RData::SOA(data) if data.serial == serial));
        p.quiet();
    };

    let old = stage(1, "blue", 2);
    let mut server = p.fixture.start(true);
    observe(&server, 1, 2, &p.blue, EXACT);
    stage(2, "partial", 3);
    let readers = (0..8).map(|id| server.send(id, WWW)).collect::<Vec<_>>();
    server.reload(
        "tdnsd: authority reload failed: forwarder unavailable in one or more resolver views",
    );
    for (id, reader) in readers.iter().enumerate() {
        check(receive(reader).0, id as u16, WWW, true, LOCAL);
    }
    assert_eq!(fs::read(&active).unwrap(), old);
    observe(&server, 1, 2, &p.blue, "rejected.lab.example.com.");
    let new = stage(2, "green", 4);
    server.reload("tdnsd: authority boundary synced 2");
    assert_eq!(fs::read(&active).unwrap(), new);
    observe(&server, 1, 2, &p.blue, "paused.lab.example.com.");
    server.child.kill().unwrap();
    assert_eq!(server.child.wait().unwrap().signal(), Some(9));
    drop(server);
    fs::remove_file(p.fixture.dir.join("candidate.json")).unwrap();
    let recovered = p.fixture.start(false);
    assert_eq!(fs::read(active).unwrap(), new);
    observe(&recovered, 2, 4, &p.green, EXACT);
    println!("Q034 rejected=1 synced=2 live=1 killed=9 recovered=2 views=2");
}
