//! S05-CACHE-PERSISTENCE-001: native persistence is opt-in and restores only
//! unsigned, non-ECS direct-route answers under the same resolver policy.

use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

use hickory_proto::{
    op::{Edns, Message, MessageType, OpCode, Query, ResponseCode},
    rr::{
        Name, RData, Record, RecordType,
        rdata::{A, AAAA, SOA},
    },
};
use tdns_engine::Resolve;
use tdns_resolver::{PersistentCacheRestore, Setup};
use tdns_transport::{Ingress, Transport};
use tdns_wire::datagram::Datagram;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    sync::mpsc,
    time::Instant,
};

static NEXT_DIRECTORY: AtomicUsize = AtomicUsize::new(1);

struct TempDirectory(std::path::PathBuf);

impl TempDirectory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "tdns-native-cache-{}-{}",
            std::process::id(),
            NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self(path)
    }
}

impl Drop for TempDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn query(id: u16, name: &str) -> Datagram {
    query_type(id, name, RecordType::A)
}

fn query_type(id: u16, name: &str, kind: RecordType) -> Datagram {
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(Name::from_ascii(name).unwrap(), kind));
    Datagram::decode(&message.to_vec().unwrap()).unwrap()
}

fn query_do(id: u16, name: &str) -> Datagram {
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    let mut edns = Edns::new();
    edns.set_dnssec_ok(true);
    message.set_edns(edns);
    Datagram::decode(&message.to_vec().unwrap()).unwrap()
}

fn ingress() -> Ingress {
    Ingress {
        peer: "127.0.0.31:53000".parse().unwrap(),
        proxy_peer: None,
        listener: "127.0.0.1:53001".parse().unwrap(),
        transport: Transport::Udp,
        deadline: Instant::now() + Duration::from_secs(2),
    }
}

fn setup(address: SocketAddr, path: &std::path::Path, policy: [u8; 32]) -> Setup {
    let config = serde_json::json!({
        "views": [{"clients": "127.0.0.0/8", "default": {
            "mode": "udp", "address": address, "validate": false
        }}]
    });
    let mut setup = Setup::read(config.to_string().as_bytes()).unwrap();
    let status = setup.service.enable_persistent_cache(path, policy).unwrap();
    assert!(matches!(
        status,
        PersistentCacheRestore::Missing | PersistentCacheRestore::Restored(_)
    ));
    setup
}

async fn serve(peer: UdpSocket, seen: mpsc::UnboundedSender<()>) {
    let mut packet = [0; 2048];
    loop {
        let Ok((size, client)) = peer.recv_from(&mut packet).await else {
            return;
        };
        let Ok(request) = Message::from_vec(&packet[..size]) else {
            continue;
        };
        let Some(question) = request.queries.first() else {
            continue;
        };
        let name = question.name().clone();
        let mut reply = Message::response(request.metadata.id, OpCode::Query);
        reply.metadata.recursion_available = true;
        reply.add_query(question.clone());
        if name == Name::from_ascii("absent.native.test.").unwrap()
            || name == Name::from_ascii("nodata.native.test.").unwrap()
        {
            if name == Name::from_ascii("absent.native.test.").unwrap() {
                reply.metadata.response_code = ResponseCode::NXDomain;
            }
            reply.add_authority(Record::from_rdata(
                Name::from_ascii("native.test.").unwrap(),
                60,
                RData::SOA(SOA::new(
                    Name::from_ascii("ns.native.test.").unwrap(),
                    Name::from_ascii("hostmaster.native.test.").unwrap(),
                    1,
                    60,
                    60,
                    600,
                    30,
                )),
            ));
        } else {
            let answer = match question.query_type() {
                RecordType::AAAA => {
                    RData::AAAA(AAAA(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 87)))
                }
                _ => RData::A(A(Ipv4Addr::new(192, 0, 2, 87))),
            };
            reply.add_answer(Record::from_rdata(name, 60, answer));
        }
        let _ = seen.send(());
        let _ = peer.send_to(&reply.to_vec().unwrap(), client).await;
    }
}

async fn serve_tcp(listener: TcpListener, seen: mpsc::UnboundedSender<()>) {
    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        let seen = seen.clone();
        tokio::spawn(async move {
            loop {
                let mut length = [0; 2];
                if stream.read_exact(&mut length).await.is_err() {
                    return;
                }
                let mut packet = vec![0; usize::from(u16::from_be_bytes(length))];
                if stream.read_exact(&mut packet).await.is_err() {
                    return;
                }
                let Ok(request) = Message::from_vec(&packet) else {
                    return;
                };
                let Some(question) = request.queries.first() else {
                    return;
                };
                let mut reply = Message::response(request.metadata.id, OpCode::Query);
                reply.metadata.recursion_available = true;
                reply.add_query(question.clone());
                reply.add_answer(Record::from_rdata(
                    question.name().clone(),
                    60,
                    RData::A(A(Ipv4Addr::new(192, 0, 2, 88))),
                ));
                let response = reply.to_vec().unwrap();
                let Ok(length) = u16::try_from(response.len()) else {
                    return;
                };
                if stream.write_all(&length.to_be_bytes()).await.is_err()
                    || stream.write_all(&response).await.is_err()
                {
                    return;
                }
                let _ = seen.send(());
            }
        });
    }
}

#[tokio::test]
async fn s05_cache_persistence_001_native_unsigned_answers_restore_without_peer_work() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = peer.local_addr().unwrap();
    let (sent, mut received) = mpsc::unbounded_channel();
    let server = tokio::spawn(serve(peer, sent));
    let directory = TempDirectory::new();
    let path = directory.0.join("native-cache.bin");
    let policy = [0x91; 32];

    let first = setup(address, &path, policy);
    assert!(first.service.persist_cache_if_changed().await.unwrap());
    assert!(!first.service.persist_cache_if_changed().await.unwrap());
    assert!(
        first
            .service
            .resolve(&query(501, "warm.native.test."), ingress(), None)
            .await
            .is_some()
    );
    assert!(received.try_recv().is_ok());
    assert!(
        first
            .service
            .resolve(&query(502, "absent.native.test."), ingress(), None)
            .await
            .is_some()
    );
    assert!(received.try_recv().is_ok());
    assert!(first.service.persist_cache_if_changed().await.unwrap());
    assert!(!first.service.persist_cache_if_changed().await.unwrap());
    first.service.persist_cache().await.unwrap();
    let monitor = first.service.resource_monitor();
    let owner = monitor.persistent_cache_snapshot().unwrap();
    assert_eq!(owner.entries, Some(2));
    assert!(owner.entry_limit >= 2);
    assert!(owner.reserved_bytes.is_some_and(|bytes| bytes > 0));
    assert!(owner.byte_limit > 0);
    drop(first);

    let restored = setup(address, &path, policy);
    let positive = restored
        .service
        .resolve(&query(601, "warm.native.test."), ingress(), None)
        .await
        .unwrap();
    let positive = Message::from_vec(&positive.encode_public().unwrap()).unwrap();
    assert_eq!(positive.metadata.id, 601);
    assert_eq!(positive.answers.len(), 1);
    assert_eq!(
        positive.answers[0].try_borrow::<A>().unwrap().data().0,
        Ipv4Addr::new(192, 0, 2, 87)
    );
    let negative = restored
        .service
        .resolve(&query(602, "absent.native.test."), ingress(), None)
        .await
        .unwrap();
    let negative = Message::from_vec(&negative.encode_public().unwrap()).unwrap();
    assert_eq!(negative.metadata.id, 602);
    assert_eq!(negative.metadata.response_code, ResponseCode::NXDomain);
    assert!(
        negative
            .authorities
            .iter()
            .any(|record| record.record_type() == RecordType::SOA)
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        received.try_recv().is_err(),
        "restored answers must not contact the peer"
    );
    let dnssec = restored
        .service
        .resolve(&query_do(603, "do.native.test."), ingress(), None)
        .await
        .unwrap();
    assert!(Message::from_vec(&dnssec.encode_public().unwrap()).is_ok());
    assert!(
        received.try_recv().is_ok(),
        "DO=1 must bypass the unsigned persistent cache"
    );
    server.abort();
}

#[tokio::test]
async fn s05_cache_persistence_001_native_nodata_promotes_a_and_aaaa_without_peer_work() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = peer.local_addr().unwrap();
    let (sent, mut received) = mpsc::unbounded_channel();
    let server = tokio::spawn(serve(peer, sent));
    let directory = TempDirectory::new();
    let path = directory.0.join("nodata.bin");
    let first = setup(address, &path, [0x94; 32]);
    for (id, kind) in [(701, RecordType::A), (702, RecordType::AAAA)] {
        let reply = first
            .service
            .resolve(
                &query_type(id, "nodata.native.test.", kind),
                ingress(),
                None,
            )
            .await
            .unwrap();
        let message = Message::from_vec(&reply.encode_public().unwrap()).unwrap();
        assert_eq!(message.metadata.response_code, ResponseCode::NoError);
        assert!(message.answers.is_empty());
        assert!(received.try_recv().is_ok());
    }
    first.service.persist_cache().await.unwrap();
    drop(first);
    let restored = setup(address, &path, [0x94; 32]);
    for (id, kind) in [
        (711, RecordType::A),
        (712, RecordType::AAAA),
        (713, RecordType::A),
        (714, RecordType::AAAA),
    ] {
        let reply = restored
            .service
            .resolve(
                &query_type(id, "nodata.native.test.", kind),
                ingress(),
                None,
            )
            .await
            .unwrap();
        let message = Message::from_vec(&reply.encode_public().unwrap()).unwrap();
        assert_eq!(message.metadata.id, id);
        assert_eq!(message.metadata.response_code, ResponseCode::NoError);
        assert!(message.answers.is_empty());
        let soa = message
            .authorities
            .iter()
            .find(|record| record.record_type() == RecordType::SOA)
            .unwrap();
        assert!((1..=30).contains(&soa.ttl));
        assert!(received.try_recv().is_err());
    }
    server.abort();
}

#[tokio::test]
async fn s05_cache_persistence_001_native_tcp_unsigned_answer_restores() {
    let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = peer.local_addr().unwrap();
    let (sent, mut received) = mpsc::unbounded_channel();
    let server = tokio::spawn(serve_tcp(peer, sent));
    let directory = TempDirectory::new();
    let path = directory.0.join("native-tcp-cache.bin");
    let policy = [0xa7; 32];
    let config = serde_json::json!({
        "views": [{"clients": "127.0.0.0/8", "default": {
            "mode": "tcp", "address": address, "validate": false
        }}]
    });

    let mut first = Setup::read(config.to_string().as_bytes()).unwrap();
    first
        .service
        .enable_persistent_cache(&path, policy)
        .unwrap();
    let cold = first
        .service
        .resolve(&query(801, "tcp.native.test."), ingress(), None)
        .await
        .unwrap();
    let cold = Message::from_vec(&cold.encode_public().unwrap()).unwrap();
    assert_eq!(
        cold.answers[0].try_borrow::<A>().unwrap().data().0,
        Ipv4Addr::new(192, 0, 2, 88)
    );
    assert!(received.try_recv().is_ok());
    first.service.persist_cache().await.unwrap();
    drop(first);

    let mut restored = Setup::read(config.to_string().as_bytes()).unwrap();
    assert!(matches!(
        restored
            .service
            .enable_persistent_cache(&path, policy)
            .unwrap(),
        PersistentCacheRestore::Restored(1)
    ));
    let warm = restored
        .service
        .resolve(&query(802, "tcp.native.test."), ingress(), None)
        .await
        .unwrap();
    let warm = Message::from_vec(&warm.encode_public().unwrap()).unwrap();
    assert_eq!(warm.metadata.id, 802);
    assert_eq!(
        warm.answers[0].try_borrow::<A>().unwrap().data().0,
        Ipv4Addr::new(192, 0, 2, 88)
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        received.try_recv().is_err(),
        "restored TCP-route answer must not contact the peer"
    );
    server.abort();
}

#[tokio::test]
async fn s05_cache_persistence_001_native_policy_mismatch_starts_empty() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = peer.local_addr().unwrap();
    let (sent, mut received) = mpsc::unbounded_channel();
    let server = tokio::spawn(serve(peer, sent));
    let directory = TempDirectory::new();
    let path = directory.0.join("native-cache.bin");
    let first = setup(address, &path, [0x32; 32]);
    assert!(
        first
            .service
            .resolve(&query(701, "warm.native.test."), ingress(), None)
            .await
            .is_some()
    );
    assert!(received.try_recv().is_ok());
    first.service.persist_cache().await.unwrap();
    drop(first);

    let mismatched = Setup::read(
        serde_json::json!({
            "views": [{"clients": "127.0.0.0/8", "default": {
                "mode": "udp", "address": address, "validate": false
            }}]
        })
        .to_string()
        .as_bytes(),
    )
    .unwrap();
    let mut mismatched = mismatched;
    assert_eq!(
        mismatched
            .service
            .enable_persistent_cache(&path, [0x33; 32])
            .unwrap(),
        PersistentCacheRestore::PolicyMismatch
    );
    assert!(
        mismatched
            .service
            .resolve(&query(702, "warm.native.test."), ingress(), None)
            .await
            .is_some()
    );
    assert!(
        received.try_recv().is_ok(),
        "policy mismatch must perform fresh peer work"
    );
    server.abort();
}

#[tokio::test]
async fn s05_cache_persistence_001_native_aaaa_answer_and_denial_restore() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = peer.local_addr().unwrap();
    let (sent, mut received) = mpsc::unbounded_channel();
    let server = tokio::spawn(serve(peer, sent));
    let directory = TempDirectory::new();
    let path = directory.0.join("native-aaaa-cache.bin");
    let policy = [0x6a; 32];
    let first = setup(address, &path, policy);

    let positive = first
        .service
        .resolve(
            &query_type(901, "warm.native.test.", RecordType::AAAA),
            ingress(),
            None,
        )
        .await
        .unwrap();
    assert!(Message::from_vec(&positive.encode_public().unwrap()).is_ok());
    assert!(received.try_recv().is_ok());
    let negative = first
        .service
        .resolve(
            &query_type(902, "absent.native.test.", RecordType::AAAA),
            ingress(),
            None,
        )
        .await
        .unwrap();
    let negative = Message::from_vec(&negative.encode_public().unwrap()).unwrap();
    assert_eq!(negative.metadata.response_code, ResponseCode::NXDomain);
    assert!(received.try_recv().is_ok());
    first.service.persist_cache().await.unwrap();
    drop(first);

    let restored = setup(address, &path, policy);
    let positive = restored
        .service
        .resolve(
            &query_type(903, "warm.native.test.", RecordType::AAAA),
            ingress(),
            None,
        )
        .await
        .unwrap();
    let positive = Message::from_vec(&positive.encode_public().unwrap()).unwrap();
    assert_eq!(positive.metadata.id, 903);
    assert_eq!(positive.answers.len(), 1);
    assert_eq!(
        positive.answers[0].try_borrow::<AAAA>().unwrap().data().0,
        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 87)
    );
    let negative = restored
        .service
        .resolve(
            &query_type(904, "absent.native.test.", RecordType::AAAA),
            ingress(),
            None,
        )
        .await
        .unwrap();
    let negative = Message::from_vec(&negative.encode_public().unwrap()).unwrap();
    assert_eq!(negative.metadata.id, 904);
    assert_eq!(negative.metadata.response_code, ResponseCode::NXDomain);
    assert!(
        negative
            .authorities
            .iter()
            .any(|record| { record.record_type() == RecordType::SOA })
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        received.try_recv().is_err(),
        "restored AAAA answers must not contact the peer"
    );
    server.abort();
}
