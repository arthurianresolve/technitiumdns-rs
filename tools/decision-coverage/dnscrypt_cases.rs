// Compiled in the disposable tdns-dnscrypt test module only.
fn extension_cases() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
    let mark = |id: &str| eprintln!("DC-CASE {id}");
    let s = identity();
    let key = *s.key().as_bytes();
    let long = format!("2.{}", vec!["a".repeat(63); 4].join("."));
    for (id, addr, name) in [
        ("stamp", "127.0.0.1:443", "2.a-b"),
        ("port", "127.0.0.1:0", "2.a-b"),
        ("unspecified", "0.0.0.0:443", "2.a-b"),
        ("multicast", "224.0.0.1:443", "2.a-b"),
        ("long-name", "127.0.0.1:443", long.as_str()),
        ("version", "127.0.0.1:443", "3.a-b"),
        ("empty-label", "127.0.0.1:443", "2..a-b"),
        ("leading", "127.0.0.1:443", "2.-ab"),
        ("trailing", "127.0.0.1:443", "2.ab-"),
        ("underscore", "127.0.0.1:443", "2.a_b"),
        ("weak", "127.0.0.1:443", "2.a-b"),
    ] {
        mark(id);
        let k = if id == "weak" { [0; 32] } else { key };
        assert_eq!(
            Stamp::new(addr.parse().unwrap(), k, name).is_ok(),
            id == "stamp"
        );
    }
    let encoded = s.encode();
    for id in ["encoded", "stamp-size", "stamp-short", "stamp-id", "suffix"] {
        let mut bytes = B64.decode(&encoded[7..]).unwrap();
        match id {
            "stamp-size" => bytes.resize(400, 0),
            "stamp-short" => bytes.truncate(8),
            "stamp-id" => bytes[0] = 0,
            "suffix" => bytes.push(1),
            _ => {}
        }
        mark(id);
        let stamp = format!("sdns://{}", B64.encode(&bytes));
        assert_eq!(stamp.parse::<Stamp>().is_ok(), id == "encoded");
    }
    for (id, source, budget) in [
        ("route", "::1", 1),
        ("family", "127.0.0.1", 1),
        ("zero-budget", "::1", 0),
    ] {
        mark(id);
        assert_eq!(
            Client::new(
                s.clone(),
                Some(source.parse().unwrap()),
                Duration::from_secs(budget)
            )
            .is_ok(),
            id == "route"
        );
    }
    let q = query();
    for id in ["message", "extra", "type", "opcode", "count"] {
        let mut m = q.clone();
        match id {
            "type" => m.metadata.message_type = MessageType::Response,
            "opcode" => m.metadata.op_code = OpCode::Update,
            "count" => m.queries.clear(),
            _ => {}
        }
        let mut b = wire(&m).unwrap();
        if id == "extra" {
            b.push(0)
        }
        mark(id);
        assert_eq!(parse(&b, MessageType::Query).is_ok(), id == "message");
    }
    let point = *public_key(&[32; 32]).as_bytes();
    let mut alias = point;
    alias[31] |= 128;
    let mut one = [0; 32];
    one[0] = 1;
    for (id, k) in [
        ("public", point),
        ("null-key", [0; 32]),
        ("alias", alias),
        ("torsion", one),
    ] {
        mark(id);
        assert_eq!(validate_key(k).is_ok(), id == "public");
    }
    let shared = Shared::new(2, point, &[31; 32]).unwrap();
    let n = [0; 24];
    for (id, len) in [("seal", 13), ("tight", 12), ("excess", MAX + 1)] {
        mark(id);
        assert_eq!(shared.seal(&n, &[0; 12], len).is_ok(), id == "seal");
    }
    let Shared::ChaCha(cipher) = &shared else {
        panic!()
    };
    for (id, index, marker) in [("pad", 12, 128), ("bad-pad", 12, 127), ("early", 11, 128)] {
        let mut plain = [0; 16];
        plain[index] = marker;
        let encrypted = cipher.encrypt((&n).into(), plain.as_slice()).unwrap();
        mark(id);
        assert_eq!(shared.open(&n, &encrypted).is_ok(), id == "pad");
    }
    let t = now().unwrap();
    mark("day-plus");
    assert!(issue(&[13; 32], 1, t, t + 86401).is_err());
    mark("day");
    let entry = issue(&[13; 32], 1, t, t + 86400).unwrap();
    let server = Server::new(s.clone(), &entry).unwrap();
    server::exercise_state(s.clone(), &entry);
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(client::exercise_client(s.clone(), q.clone(), &entry));
    let mut ask = q.clone();
    ask.queries[0] = s.question();
    for id in [
        "provider",
        "wrong-provider",
        "answers",
        "authorities",
        "past",
        "tiny",
    ] {
        let mut m = ask.clone();
        let rr = Record::from_rdata(
            s.question().name,
            1,
            RData::TXT(TXT::try_new([b"a".as_slice()].into_iter()).unwrap()),
        );
        match id {
            "wrong-provider" => m = q.clone(),
            "answers" => m.answers.push(rr),
            "authorities" => m.authorities.push(rr),
            _ => {}
        }
        let mut b = wire(&m).unwrap();
        if id == "tiny" {
            b.truncate(11)
        }
        mark(id);
        assert_eq!(
            server
                .receive_at(&b, false, if id == "past" { t - 1 } else { t })
                .is_ok(),
            id == "provider"
        );
    }
    let mut legacy = wire(&ask).unwrap();
    let start = legacy.len();
    legacy[11] = 1;
    legacy.extend([0; 9]);
    legacy.extend([0, 5, 0, 12, 0, 1, 0]);
    for (id, index) in [
        ("legacy", 0),
        ("counts", 11),
        ("name", 13),
        ("small", 1),
        ("root", start + 5),
        ("rdlen", start + 10),
        ("option", start + 12),
        ("optlen", start + 14),
        ("fill", start + 15),
    ] {
        let mut b = legacy.clone();
        if index == 1 {
            b.truncate(start + 14)
        } else if index > 1 {
            b[index] ^= 1
        }
        mark(id);
        assert_eq!(server.receive_at(&b, false, t).is_ok(), id == "legacy");
    }
    for (i, id) in ["udp", "tcp", "overflow"].iter().enumerate() {
        let mut nonce = [0; 24];
        nonce[0] = i as u8;
        let (shared, p) = packet(&entry, nonce, &wire(&q).unwrap());
        mark(id);
        let Request::Query(_, reply) = server.receive_at(&p, *id == "tcp", t).unwrap() else {
            panic!()
        };
        let mut m = Message::response(54, OpCode::Query);
        m.add_query(q.queries[0].clone());
        if *id == "overflow" {
            m.add_answer(Record::from_rdata(
                q.queries[0].name.clone(),
                1,
                RData::TXT(TXT::try_new([vec![0; 250]].into_iter()).unwrap()),
            ));
        }
        let encrypted = reply.encrypt(&wire(&m).unwrap()).unwrap();
        let clear = shared
            .open(encrypted[8..32].try_into().unwrap(), &encrypted[32..])
            .unwrap();
        assert_eq!(
            response(&q, &clear).unwrap().metadata.truncation,
            *id == "overflow"
        );
    }
}
