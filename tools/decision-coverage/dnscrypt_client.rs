// Runs in client.rs in a scratch copy. No external upstream.
#[cfg(test)]
pub(super) async fn exercise_client(stamp: Stamp, question: Message, entry: &[u8]) {
    use hickory_proto::rr::{Name, Record, rdata::TXT};
    let mark = |id: &str| eprintln!("DC-CASE {id}");
    for (id, addr) in [("default4", "127.0.0.1:0"), ("default6", "[::1]:0")] {
        let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let target = Stamp::new(addr, *stamp.key().as_bytes(), "2.example").unwrap();
        mark(id);
        let client = Client::new(target, None, Duration::from_secs(3)).unwrap();
        assert_eq!(client.local.is_ipv4(), addr.is_ipv4());
        assert!(client.local.ip().is_unspecified());
        let serve = async {
            let (mut stream, peer) = listener.accept().await.unwrap();
            assert_eq!(peer.ip(), addr.ip());
            assert_eq!(stream.read_u16().await.unwrap(), 12);
            let mut b = [0; 12];
            stream.read_exact(&mut b).await.unwrap();
            stream.write_u16(12).await.unwrap();
            stream.write_all(&b).await.unwrap();
        };
        let (reply, _) = tokio::join!(client.send(&[1; 12], true), serve);
        assert_eq!(reply.unwrap(), [1; 12]);
    }
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = udp.local_addr().unwrap();
    let tcp = tokio::net::TcpListener::bind(addr).await.unwrap();
    let stamp = Stamp::new(addr, *stamp.key().as_bytes(), "2.example").unwrap();
    let client = Client::new(stamp.clone(), None, Duration::from_secs(3)).unwrap();
    let server = Server::new(stamp.clone(), entry).unwrap();
    for id in [
        "discover",
        "tc-discovery",
        "rcode",
        "owner",
        "class",
        "stale-cert",
        "oversized-udp",
    ] {
        let serve = async {
            let mut buf = [0; 512];
            let (n, remote) = udp.recv_from(&mut buf).await.unwrap();
            let Request::Certificate(data) = server.receive(&buf[..n], false).unwrap() else {
                panic!()
            };
            let mut m = parse(&data, MessageType::Response).unwrap();
            match id {
                "tc-discovery" => m.metadata.truncation = true,
                "rcode" => m.metadata.response_code = ResponseCode::ServFail,
                "owner" => m.answers[0].name = Name::root(),
                "class" => m.answers[0].dns_class = DNSClass::CH,
                "stale-cert" => {
                    let t = now().unwrap();
                    let b = issue(&[13; 32], 99, t - 600, t - 60).unwrap();
                    m.answers[0].data =
                        RData::TXT(TXT::try_new(std::iter::once(&b[..124])).unwrap());
                }
                _ => {}
            }
            let mut bytes = wire(&m).unwrap();
            if id == "oversized-udp" {
                bytes.resize(MAX + 1, 0)
            }
            udp.send_to(&bytes, remote).await.unwrap();
        };
        mark(id);
        let (found, _) = tokio::join!(client.discover(false), serve);
        assert_eq!(found.is_ok(), id == "discover");
    }
    for id in ["stream", "short-stream"] {
        let serve = async {
            let (mut stream, _) = tcp.accept().await.unwrap();
            assert_eq!(stream.read_u16().await.unwrap(), 12);
            let mut b = [0; 12];
            stream.read_exact(&mut b).await.unwrap();
            stream
                .write_u16(if id == "stream" { 12 } else { 11 })
                .await
                .unwrap();
            if id == "stream" {
                stream.write_all(&b).await.unwrap()
            }
        };
        mark(id);
        let (result, _) = tokio::join!(client.send(&[0; 12], true), serve);
        assert_eq!(result.is_ok(), id == "stream");
    }
    let serve_cert = async || {
        let mut buf = [0; 512];
        let (n, remote) = udp.recv_from(&mut buf).await.unwrap();
        let Request::Certificate(data) = server.receive(&buf[..n], false).unwrap() else {
            panic!()
        };
        udp.send_to(&data, remote).await.unwrap();
    };
    mark("cold");
    let (fresh, _) = tokio::join!(client.session(), serve_cert());
    let fresh = fresh.unwrap();
    mark("warm");
    assert!(std::sync::Arc::ptr_eq(
        &fresh,
        &client.session().await.unwrap()
    ));
    for id in ["refresh", "rollback", "expired-session"] {
        let mut cert = fresh.cert.clone();
        if id == "rollback" {
            cert.serial += 1
        }
        if id == "expired-session" {
            cert.end = now().unwrap() - 1
        }
        let old = std::sync::Arc::new(Session {
            cert,
            shared: Shared::new(2, fresh.cert.key, &[3; 32]).unwrap(),
            public: *public_key(&[3; 32]).as_bytes(),
            refresh: Instant::now() - Duration::from_secs(1),
        });
        *client.session.lock().await = Some(old.clone());
        mark(id);
        let (selected, _) = tokio::join!(client.session(), serve_cert());
        assert_eq!(
            std::sync::Arc::ptr_eq(&old, &selected.unwrap()),
            id == "rollback"
        );
    }
    for id in [
        "normal-query",
        "large-query-again",
        "large-query",
        "too-large",
        "missing-query",
        "qr",
        "retry-query",
    ] {
        let mut q = question.clone();
        if id == "missing-query" {
            q.queries.clear()
        }
        if id == "qr" {
            q.metadata.message_type = MessageType::Response
        }
        if matches!(id, "large-query" | "large-query-again" | "too-large") {
            let fields = if id.starts_with("large-query") { 5 } else { 17 };
            let txt = TXT::try_new((0..fields).map(|_| vec![0; 250])).unwrap();
            q.add_answer(Record::from_rdata(
                q.queries[0].name.clone(),
                1,
                RData::TXT(txt),
            ));
        }
        mark(id);
        if matches!(id, "too-large" | "missing-query" | "qr") {
            assert!(client.exchange(&q).await.is_err());
            continue;
        }
        let serve = async {
            let answer = |p: &[u8], stream: bool| {
                let Request::Query(_, r) = server.receive(p, stream).unwrap() else {
                    panic!()
                };
                let mut m = Message::response(q.metadata.id, OpCode::Query);
                m.add_query(q.queries[0].clone());
                m.metadata.truncation = !stream && id == "retry-query";
                r.encrypt(&wire(&m).unwrap()).unwrap()
            };
            let mut buf = [0; MAX];
            if !id.starts_with("large-query") {
                let (n, remote) = udp.recv_from(&mut buf).await.unwrap();
                udp.send_to(&answer(&buf[..n], false), remote)
                    .await
                    .unwrap();
            }
            if id != "normal-query" {
                let (mut stream, _) = tcp.accept().await.unwrap();
                let n = stream.read_u16().await.unwrap() as usize;
                stream.read_exact(&mut buf[..n]).await.unwrap();
                let a = answer(&buf[..n], true);
                stream.write_u16(a.len() as u16).await.unwrap();
                stream.write_all(&a).await.unwrap();
            }
        };
        let (result, _) = tokio::join!(client.exchange(&q), serve);
        assert!(!response(&q, &result.unwrap()).unwrap().metadata.truncation);
    }
}
