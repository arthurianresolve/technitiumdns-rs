use super::*;
use ed25519_dalek::SigningKey;
use hickory_proto::{
    op::Query,
    rr::{Name, RData, Record, RecordType, rdata::TXT},
};
use std::time::Duration;

fn identity() -> Stamp {
    let signer = SigningKey::from_bytes(&[13; 32]);
    Stamp::new(
        "[::1]:443".parse().unwrap(),
        signer.verifying_key().to_bytes(),
        "2.dnscrypt-cert.example",
    )
    .unwrap()
}
fn query() -> Message {
    let mut m = Message::new(54, MessageType::Query, OpCode::Query);
    m.add_query(Query::query(
        Name::from_ascii("www.example.").unwrap(),
        RecordType::TXT,
    ));
    m
}
fn packet(bundle: &[u8], nonce: [u8; 24], plain: &[u8]) -> (Shared, Vec<u8>) {
    let cert = Certificate::read(&bundle[..124], identity().key()).unwrap();
    let key = Zeroizing::new([32; 32]);
    let shared = Shared::new(cert.suite, cert.key, &key).unwrap();
    let mut out = cert.magic.to_vec();
    out.extend(public_key(&key).as_bytes());
    out.extend(&nonce[..12]);
    out.extend(shared.seal(&nonce, plain, 192).unwrap());
    (shared, out)
}
#[test]
fn stamp_round_trip_and_bounds() {
    let stamp = identity().encode();
    let parsed = stamp.parse::<Stamp>().unwrap();
    assert_eq!(parsed.address(), identity().address());
    assert_eq!(parsed.encode(), stamp);
    for bad in ["sdns://", "sdns://AQ", "sdns://_w", "https://example"] {
        assert!(bad.parse::<Stamp>().is_err())
    }
    assert!(format!("{stamp}AAAA").parse::<Stamp>().is_err());
    assert!(Stamp::new(parsed.address(), [0; 32], "2.example").is_err());
    assert!(Stamp::new(parsed.address(), *parsed.key().as_bytes(), "2.bad..name").is_err());
}
#[test]
fn bundle_authenticity_and_validity() {
    let now = now().unwrap();
    let mut entry = issue(&[13; 32], 1, now - 30, now + 300).unwrap();
    let cert = Certificate::read(&entry[..124], identity().key()).unwrap();
    let other = SigningKey::from_bytes(&[14; 32]).verifying_key();
    assert!(Certificate::read(&entry[..124], &other).is_err());
    assert!(issue(&[13; 32], 5, now, now + 86_401).is_err());
    assert!(cert.valid(now - 30) && cert.valid(now + 300));
    assert!(!cert.valid(now - 31) && !cert.valid(now + 301));
    for pos in [0, 8, 90, 116, 140] {
        entry[pos] ^= 1;
        assert!(Server::new(identity(), &entry).is_err());
        entry[pos] ^= 1;
    }
    assert!(Server::new(identity(), &entry[..155]).is_err());
    assert!(Server::new(identity(), &[entry.as_slice(), entry.as_slice()].concat()).is_err());
    assert!(Server::new(identity(), &issue(&[13; 32], 2, now - 30, now - 1).unwrap()).is_err());
    assert!(
        Server::new(
            identity(),
            &issue(&[13; 32], 3, now + 5, now + 300).unwrap()
        )
        .is_err()
    );
    assert!(issue(&[13; 32], 4, now, now).is_err());
}
#[test]
fn overlap_and_replay_survive_replacement() {
    let t = now().unwrap();
    let first = issue(&[13; 32], 1, t - 5, t + 120).unwrap();
    let second = issue(&[13; 32], 2, t - 1, t + 300).unwrap();
    let initial = Server::new(identity(), &first).unwrap();
    let plain = wire(&query()).unwrap();
    let (_, mut packet1) = packet(&first, [0; 24], &plain);
    packet1[65] ^= 1;
    assert!(initial.receive(&packet1, false).is_err());
    packet1[65] ^= 1;
    assert!(initial.receive(&packet1, false).is_ok());
    assert!(initial.replacement(&[]).is_err());
    let server = initial
        .replacement(&[first.as_slice(), second.as_slice()].concat())
        .unwrap();
    assert!(server.receive(&packet1, true).is_err());
    let mut nonce = [0; 24];
    nonce[0] = 1;
    let (_, packet2) = packet(&first, nonce, &plain);
    assert!(server.receive(&packet2, true).is_ok());
    assert!(server.receive(&plain, false).is_err());
    let mut q = query();
    q.queries[0] = identity().question();
    let Request::Certificate(bytes) = server.receive(&wire(&q).unwrap(), false).unwrap() else {
        panic!()
    };
    let m = response(&q, &bytes).unwrap();
    assert_eq!(m.answers.len(), 1);
    let RData::TXT(txt) = &m.answers[0].data else {
        panic!()
    };
    assert_eq!(txt.txt_data.concat(), second[..124]);
}

#[test]
fn resource_monitor_tracks_reply_lifetime_and_shared_replay_state() {
    let t = now().unwrap();
    let entry = issue(&[13; 32], 1, t - 1, t + 300).unwrap();
    let server = Server::new(identity(), &entry).unwrap();
    let monitor = server.resource_monitor();
    let replay_entry_payload_bytes =
        2 * std::mem::size_of::<(([u8; 32], [u8; 32], u16), [u8; 12])>();
    let initial = monitor.snapshot().unwrap();
    assert_eq!(initial.active_replies, 0);
    assert_eq!(initial.certificate_entries, 1);
    assert!(initial.certificate_entry_payload_bytes > 0);
    assert_eq!(initial.shared_key_entries, 0);
    assert_eq!(initial.shared_key_payload_bytes, 0);
    assert_eq!(initial.replay_nonce_entries, 0);
    assert_eq!(initial.replay_nonce_payload_bytes, 0);
    assert_eq!(initial.dnscrypt_socket_owners, 0);

    let mut nonce = [0; 24];
    nonce[0] = 1;
    let (_, request) = packet(&entry, nonce, &wire(&query()).unwrap());
    let Request::Query(_, reply) = server.receive(&request, false).unwrap() else {
        panic!("encrypted query did not produce a reply owner")
    };
    let active = monitor.snapshot().unwrap();
    assert_eq!(active.active_replies, 1);
    assert_eq!(active.certificate_entries, 1);
    assert_eq!(
        active.certificate_entry_payload_bytes,
        initial.certificate_entry_payload_bytes
    );
    assert_eq!(active.shared_key_entries, 1);
    assert!(active.shared_key_payload_bytes > 0);
    assert_eq!(active.replay_nonce_entries, 1);
    assert_eq!(
        active.replay_nonce_payload_bytes,
        replay_entry_payload_bytes
    );
    assert_eq!(active.dnscrypt_socket_owners, 0);
    let mut report = Vec::new();
    monitor.write(&mut report).unwrap();
    let report = String::from_utf8(report).unwrap();
    assert!(report.starts_with("dnscrypt_state_ownership version=2 sampling=atomic_best_effort "));
    assert!(report.contains(&format!(
        "shared_key_payload_bytes={}",
        active.shared_key_payload_bytes
    )));
    assert!(report.contains(&format!(
        "replay_nonce_payload_bytes={replay_entry_payload_bytes}"
    )));
    assert!(report.ends_with("dnscrypt_socket_owners=0\n"));

    let next_entry = issue(&[13; 32], 2, t - 1, t + 300).unwrap();
    let replacement = server.replacement(&next_entry).unwrap();
    let rotated = replacement.resource_monitor().snapshot().unwrap();
    assert_eq!(rotated.active_replies, 1);
    assert_eq!(rotated.certificate_entries, 2);
    assert_eq!(
        rotated.certificate_entry_payload_bytes,
        2 * initial.certificate_entry_payload_bytes
    );
    assert_eq!(rotated.shared_key_entries, 0);
    assert!(rotated.shared_key_payload_bytes > 0);
    assert!(rotated.shared_key_payload_bytes < active.shared_key_payload_bytes);
    assert_eq!(rotated.replay_nonce_entries, 1);
    assert_eq!(
        rotated.replay_nonce_payload_bytes,
        replay_entry_payload_bytes
    );
    assert_eq!(rotated.dnscrypt_socket_owners, 0);
    drop(reply);
    let reply_dropped = monitor.snapshot().unwrap();
    assert_eq!(reply_dropped.active_replies, 0);
    assert_eq!(reply_dropped.certificate_entries, 2);
    assert_eq!(
        reply_dropped.certificate_entry_payload_bytes,
        rotated.certificate_entry_payload_bytes
    );
    assert_eq!(reply_dropped.shared_key_entries, 0);
    assert_eq!(reply_dropped.shared_key_payload_bytes, 0);
    assert_eq!(reply_dropped.replay_nonce_entries, 1);
    assert_eq!(
        reply_dropped.replay_nonce_payload_bytes,
        replay_entry_payload_bytes
    );
    assert_eq!(reply_dropped.dnscrypt_socket_owners, 0);
    drop((server, replacement));
    let released = monitor.snapshot().unwrap();
    assert_eq!(released.active_replies, 0);
    assert_eq!(released.certificate_entries, 0);
    assert_eq!(released.certificate_entry_payload_bytes, 0);
    assert_eq!(released.shared_key_entries, 0);
    assert_eq!(released.shared_key_payload_bytes, 0);
    assert_eq!(released.replay_nonce_entries, 0);
    assert_eq!(released.replay_nonce_payload_bytes, 0);
    assert_eq!(released.dnscrypt_socket_owners, 0);
}
#[test]
fn authenticated_udp_truncation_and_response_binding() {
    let t = now().unwrap();
    let entry = issue(&[13; 32], 1, t - 1, t + 300).unwrap();
    let server = Server::new(identity(), &entry).unwrap();
    let q = query();
    let (shared, p) = packet(&entry, [0; 24], &wire(&q).unwrap());
    let Request::Query(_, reply) = server.receive(&p, false).unwrap() else {
        panic!()
    };
    let mut answer = Message::response(54, OpCode::Query);
    answer.add_query(q.queries[0].clone());
    let txt = TXT::try_new(std::iter::once(vec![0; 250])).unwrap();
    answer.add_answer(Record::from_rdata(
        q.queries[0].name.clone(),
        1,
        RData::TXT(txt),
    ));
    let encrypted = reply.encrypt(&wire(&answer).unwrap()).unwrap();
    assert!(encrypted.len() <= p.len());
    assert_ne!(&encrypted[20..32], &[0; 12]);
    let bytes = shared
        .open(encrypted[8..32].try_into().unwrap(), &encrypted[32..])
        .unwrap();
    assert!(response(&q, &bytes).unwrap().metadata.truncation);
    answer.metadata.id += 1;
    assert!(response(&q, &wire(&answer).unwrap()).is_err());
    answer.metadata.id -= 1;
    answer.queries[0] = identity().question();
    assert!(response(&q, &wire(&answer).unwrap()).is_err());
}
#[tokio::test]
async fn failed_discovery_sends_only_the_provider_question() {
    use tokio::{
        io::AsyncReadExt,
        net::{TcpListener, UdpSocket},
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let udp = UdpSocket::bind(address).await.unwrap();
    let s = Stamp::new(address, *identity().key().as_bytes(), "2.example").unwrap();
    let client = Client::new(s.clone(), None, Duration::from_secs(2)).unwrap();
    let peer = async {
        let mut buf = [0; MAX];
        let (n, from) = udp.recv_from(&mut buf).await.unwrap();
        assert_eq!(
            parse(&buf[..n], MessageType::Query).unwrap().queries,
            [s.question()]
        );
        udp.send_to(&[0; 12], from).await.unwrap();
        let (mut tcp, _) = listener.accept().await.unwrap();
        let size = usize::from(tcp.read_u16().await.unwrap());
        tcp.read_exact(&mut buf[..size]).await.unwrap();
        assert_eq!(
            parse(&buf[..size], MessageType::Query).unwrap().queries,
            [s.question()]
        );
    };
    let q = query();
    let (result, ()) = tokio::join!(client.query(&q), async {
        tokio::time::timeout(Duration::from_secs(3), peer)
            .await
            .unwrap()
    });
    assert!(result.is_err());
}

#[test]
fn invalid_key_and_padding_are_rejected() {
    let key = Zeroizing::new([45; 32]);
    assert!(Shared::new(2, [0; 32], &key).is_err());
    let public = public_key(&key);
    let shared = Shared::new(2, *public.as_bytes(), &key).unwrap();
    let Shared::ChaCha(c) = &shared else { panic!() };
    let nonce = [0u8; 24];
    for tail in [0, 1, 127, 255] {
        let mut buf = wire(&query()).unwrap();
        buf.push(tail);
        let ct = c.encrypt((&nonce).into(), buf.as_slice()).unwrap();
        assert!(shared.open(&nonce, &ct).is_err());
    }
}

// DNSCrypt/dnscrypt-protocol 6f7f1bd, classical reproducible test vectors.
#[test]
fn published_classical_packets() {
    fn hex(s: &str) -> Vec<u8> {
        s.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|b| u8::from_str_radix(str::from_utf8(b).unwrap(), 16).unwrap())
            .collect()
    }
    let pk = hex("03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8");
    let raw = hex(concat!(
        "444e5343000200003a570ea17f47b80217977fbb455840bfd50ab32f5fbf2aab",
        "c173a6a49b7a49ca55362a6c5dec47657cf515e9f99382a316dfecd964b94d1c",
        "4659cac45961400c358072d6365880d1aeea329adf9121383851ed21a28e3b75",
        "e965d0d2cd166254b1b2b3b4b5b6b7b8000000016800000068015180",
    ));
    let q = hex(concat!(
        "b1b2b3b4b5b6b7b879a631eede1bf9c98f12032cdeadd0e7a079398fc786b88c",
        "c846ec89af85a51aa0a1a2a3a4a5a6a7a8a9aaab2dae527c26386d5cd4e61152",
        "db6dd1812ff6aaf7644fc122afc70b1b580b18f10fbc26577abc759152cde31c",
        "d0afc5c5f452f8654815469723300819bed5a12015c044b94d63ec1f79e48a23",
        "968e437feb8bb8720cf4e60a0499746190c8b3eb83aeb0d858df77794270b861",
        "f86644502be0d22d6f0b2b132e9ca68538300c8d68b8e3c48190cbbf96d602f3",
        "8dfc3b4d642016ceeaf4bc2c2ded9483b9f9d4eed703a0bebc252add8822d4b9",
        "152e30670bcde9ea75a0e3e67ea576e9b1262bb2b25b4f9432311b75a2238b34",
        "bf4f868da182b85dccb1762a703bba31d04d77b4c57ec9039663959793677588",
        "b3a74ae409b0f16374dd64cbd6d47d801725b014ce9ddaf6f1aa30688c8efcbf",
        "de1d5d1d",
    ));
    let a = hex(concat!(
        "7236666e76576a38a0a1a2a3a4a5a6a7a8a9aaabc0c1c2c3c4c5c6c7c8c9cacb",
        "f2670995c6d37c2f8d2016029dd5970b893de83c02815ece9b48d9fd0b0dca87",
        "41674142fbd8e12c1120b111f366326aa71c89823a2931ac5c860dad49685ed6",
        "cc22cc13e829d2e51d1c00ea64d1d39d",
    ));
    let plain = hex(concat!(
        "12340100000100000000000003777777076578616d706c6503636f6d00000100",
        "01",
    ));
    let answer = hex(concat!(
        "12348180000100010000000003777777076578616d706c6503636f6d00000100",
        "01c00c0001000100000e1000045db8d822",
    ));

    let provider = VerifyingKey::from_bytes(pk.as_slice().try_into().unwrap()).unwrap();
    let cert = Certificate::read(&raw, &provider).unwrap();
    let key = Zeroizing::new(std::array::from_fn(|i| 64 + i as u8));
    let shared = Shared::new(cert.suite, cert.key, &key).unwrap();
    assert_eq!(cert.magic, q[..8]);
    assert_eq!(*public_key(&key).as_bytes(), q[8..40]);
    let mut n = [0; 24];
    n[..12].copy_from_slice(&q[40..52]);
    assert_eq!(shared.seal(&n, &plain, 256).unwrap(), q[52..]);
    assert_eq!(
        shared.open(a[8..32].try_into().unwrap(), &a[32..]).unwrap(),
        answer
    );
}

#[test]
fn legacy_proxy_padded_discovery() {
    let t = now().unwrap();
    let s = identity();
    let entry = issue(&[13; 32], 1, t - 5, t + 120).unwrap();
    let server = Server::new(s.clone(), &entry).unwrap();
    let mut q = query();
    q.queries[0] = s.question();
    let mut raw = wire(&q).unwrap();
    raw[11] = 1;
    raw.extend([0; 9]);
    let len = 512 - raw.len() - 2;
    raw.extend((len as u16).to_be_bytes());
    raw.extend([0, 12]);
    raw.extend(((len - 4) as u16).to_be_bytes());
    raw.resize(512, 0);

    assert!(matches!(
        server.receive(&raw, false),
        Ok(Request::Certificate(_))
    ));
    for index in [11, 13, 512 - len - 1, 512 - len + 1, 512 - len + 3, 511] {
        raw[index] ^= 1;
        assert!(server.receive(&raw, false).is_err());
        raw[index] ^= 1;
    }
}

#[test]
fn dnscrypt_clock_steps_and_withdrawal() {
    let t = now().unwrap();
    let a = issue(&[13; 32], 1, t - 30, t + 100).unwrap();
    let b = issue(&[13; 32], 2, t + 60, t + 180).unwrap();
    let server = Server::new(identity(), &[a.as_slice(), b.as_slice()].concat()).unwrap();
    let mut q = query();
    q.queries[0] = identity().question();
    let ask = wire(&q).unwrap();
    let select = |s: &Server, time: u32| {
        let Ok(Request::Certificate(bytes)) = s.receive_at(&ask, false, time) else {
            return None;
        };
        let m = response(&q, &bytes).unwrap();
        assert_eq!(m.answers.len(), 1);
        let RData::TXT(txt) = &m.answers[0].data else {
            panic!()
        };
        Some(txt.txt_data.concat())
    };
    assert_eq!(select(&server, t - 31), None);
    assert_eq!(select(&server, t - 30).unwrap(), a[..124]);
    assert_eq!(select(&server, t + 60).unwrap(), b[..124]);
    assert_eq!(select(&server, t + 59).unwrap(), a[..124]);
    assert!(server.retire_at(t + 100).unwrap().is_none());
    let retired = server.retire_at(t + 101).unwrap().unwrap();
    assert_eq!(select(&retired, t), None);
    assert_eq!(select(&retired, t + 180).unwrap(), b[..124]);
    let empty = retired.retire_at(t + 181).unwrap().unwrap();
    assert_eq!(select(&empty, t + 180), None);
    let (_, p) = packet(&a, [0; 24], &wire(&query()).unwrap());
    assert!(server.receive_at(&p, false, t + 101).is_err());
    assert!(server.receive_at(&p, false, t + 100).is_ok());
    assert!(retired.receive_at(&p, false, t + 99).is_err());
}

#[test]
fn dnscrypt_decision_cases() {
    use ed25519_dalek::Signer;
    let t = now().unwrap();
    let base = issue(&[13; 32], 1, t - 10, t + 300).unwrap();
    let other = issue(&[13; 32], 2, t - 10, t + 300).unwrap();
    let active = Server::new(identity(), &base).unwrap();
    let label = |id: &str| eprintln!("DC-CASE {id}");
    let mut discovery = query();
    discovery.queries[0] = identity().question();
    let ask = wire(&discovery).unwrap();
    for (id, time, ok) in [
        ("selected", t, true),
        ("other-suite", t, true),
        ("not-yet", t - 11, false),
    ] {
        label(id);
        assert_eq!(active.receive_at(&ask, false, time).is_ok(), ok);
    }
    for case in [
        "valid",
        "short",
        "prefix",
        "suite",
        "interval",
        "reserved",
        "zero",
        "resume",
        "long",
        "secret",
        "distinct",
        "same-magic",
        "same-key",
        "same-serial",
        "oversize",
        "partial",
        "future",
        "signature",
    ] {
        let mut b = other.clone();
        match case {
            "same-magic" => b[104..112].copy_from_slice(&base[104..112]),
            "same-key" => {
                b[72..104].copy_from_slice(&base[72..104]);
                b[124..].copy_from_slice(&base[124..]);
            }
            "same-serial" => b[112..116].copy_from_slice(&base[112..116]),
            "prefix" => b[0] ^= 1,
            "suite" => b[5] = 3,
            "interval" => b.copy_within(120..124, 116),
            "reserved" => b[104..112].fill(255),
            "zero" => b[104..112].fill(0),
            "resume" => b[104..112].copy_from_slice(b"PQResume"),
            "long" => b[120..124].copy_from_slice(&(t + 86400).to_be_bytes()),
            "secret" => b[145] ^= 1,
            "future" => b[116..120].copy_from_slice(&(t + 100).to_be_bytes()),
            _ => {}
        }
        let sig = SigningKey::from_bytes(&[13; 32]).sign(&b[72..124]);
        b[8..72].copy_from_slice(&sig.to_bytes());
        match case {
            "signature" => b[8] ^= 1,
            "distinct" | "same-magic" | "same-key" | "same-serial" => {
                b.splice(..0, base.iter().copied());
            }
            "oversize" => b.resize(9 * 156, 0),
            "partial" => b.truncate(155),
            _ => {}
        }
        label(case);
        if case == "short" {
            assert!(Certificate::read(&b[..123], identity().key()).is_err());
        } else {
            let result = active.replacement(&b);
            assert_eq!(result.is_ok(), matches!(case, "valid" | "distinct"));
            if let Ok(next) = result {
                assert_eq!(next.schedule().last().unwrap().1, 2);
            }
        }
        assert_eq!(active.schedule()[0].1, 1);
    }
    let q = query();
    for case in ["answer", "id", "question", "tc"] {
        let mut m = Message::response(if case == "id" { 55 } else { 54 }, OpCode::Query);
        m.add_query(if case == "question" {
            identity().question()
        } else {
            q.queries[0].clone()
        });
        m.metadata.truncation = case == "tc";
        label(case);
        assert_eq!(
            client::complete(&q, &wire(&m).unwrap()).ok(),
            match case {
                "answer" => Some(true),
                "tc" => Some(false),
                _ => None,
            }
        );
    }
    for case in ["header", "length", "magic", "nonce", "extension"] {
        let mut h = [1; 61];
        h[..8].copy_from_slice(RESPONSE);
        match case {
            "magic" => h[0] ^= 1,
            "nonce" => h[8] ^= 1,
            "extension" => h[20..32].fill(0),
            _ => {}
        }
        label(case);
        assert_eq!(
            client::check_header(&h[..if case == "length" { 60 } else { 61 }], &[1; 24]).is_ok(),
            case == "header"
        );
    }
    let (_, p) = packet(&base, [0; 24], &wire(&q).unwrap());
    for (id, len, time, ok) in [
        ("undersized", 80, t, false),
        ("expired", p.len(), t + 301, false),
        ("fresh", p.len(), t, true),
        ("replay", p.len(), t, false),
    ] {
        label(id);
        assert_eq!(active.receive_at(&p[..len], false, time).is_ok(), ok);
    }
    for (id, time, empty) in [("live", t, false), ("retire", t + 301, true)] {
        label(id);
        assert_eq!(active.retire_at(time).unwrap().is_some(), empty);
    }
}
