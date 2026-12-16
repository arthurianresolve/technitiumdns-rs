use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::time::Duration;

use base64::Engine as _;
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use rustls::pki_types::PrivateKeyDer;
use tdns_cache::{CacheLimits, Namespace};
use tdns_resolver::{ForwarderLimits, ResolveError, UdpForwarder};
use tdns_transport::{IngressLimits, OutboundSources, TlsIdentity, TlsTrust, serve_doh2};
use tdns_wire::datagram::Datagram;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, timeout};

fn pem(der: &[u8]) -> Vec<u8> {
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        base64::engine::general_purpose::STANDARD.encode(der),
    )
    .into_bytes()
}

fn query(id: u16) -> Datagram {
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii("doh-partition.example.").unwrap(),
        RecordType::A,
    ));
    Datagram::decode(&message.to_vec().unwrap()).unwrap()
}

#[tokio::test]
async fn s05_forward_002_doh_uri_and_trust_partition_one_shared_cache() {
    let pair = rcgen::generate_simple_self_signed(vec!["peer.lab.example.com".to_owned()]).unwrap();
    let trusted = TlsTrust::from_doh_pem(&pem(pair.cert.der().as_ref())).unwrap();
    let other =
        rcgen::generate_simple_self_signed(vec!["peer.lab.example.com".to_owned()]).unwrap();
    let untrusted = TlsTrust::from_doh_pem(&pem(other.cert.der().as_ref())).unwrap();
    let identity = TlsIdentity::from_der(
        vec![pair.cert.der().clone()],
        PrivateKeyDer::try_from(pair.signing_key.serialize_der()).unwrap(),
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer = listener.local_addr().unwrap();
    let (observed_tx, mut observed_rx) = mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        serve_doh2(
            listener,
            &identity,
            IngressLimits::default(),
            move |request| {
                observed_tx.send(request.payload.clone()).unwrap();
                let query = Message::from_vec(&request.payload).unwrap();
                let mut answer = Message::new(
                    query.metadata.id,
                    MessageType::Response,
                    query.metadata.op_code,
                );
                answer.queries.clone_from(&query.queries);
                answer.add_answer(Record::from_rdata(
                    query.queries[0].name.clone(),
                    60,
                    RData::A(A(Ipv4Addr::new(192, 0, 2, 45))),
                ));
                std::future::ready(Some(answer.to_vec().unwrap()))
            },
            async {
                let _ = stop_rx.await;
            },
        )
        .await
        .unwrap();
    });
    let limits = ForwarderLimits {
        cache: CacheLimits {
            entries: NonZeroUsize::new(8).unwrap(),
            bytes: NonZeroUsize::new(4096).unwrap(),
        },
        active: NonZeroUsize::new(2).unwrap(),
        waiters: NonZeroUsize::new(2).unwrap(),
        udp_payload: 1232,
        max_ecs_v4: 24,
        max_ecs_v6: 56,
    };
    let base = UdpForwarder::new(peer, OutboundSources::default(), limits).unwrap();
    let ipv6_peer: SocketAddr = format!("[::1]:{}", peer.port()).parse().unwrap();
    base.for_https_peer(
        ipv6_peer,
        "::1",
        &format!("https://[::1]:{}/dns-query", peer.port()),
        trusted.clone(),
    )
    .unwrap();
    let first_uri = format!("https://peer.lab.example.com:{}/dns-query", peer.port());
    let second_uri = format!(
        "https://peer.lab.example.com:{}/dns-query?variant=other",
        peer.port()
    );
    let first = base
        .for_https_peer(peer, "peer.lab.example.com", &first_uri, trusted.clone())
        .unwrap();
    let second = base
        .for_https_peer(peer, "peer.lab.example.com", &second_uri, trusted)
        .unwrap();
    let bad = base
        .for_https_peer(peer, "peer.lab.example.com", &first_uri, untrusted)
        .unwrap();
    let namespace = Namespace {
        policy_view: 1,
        route: 1,
        route_generation: 1,
        validation_policy: 0,
        validation_generation: 1,
        policy_generation: 1,
    };
    let client: IpAddr = "127.0.0.30".parse().unwrap();
    for (forwarder, id) in [(&first, 6101), (&first, 6102), (&second, 6103)] {
        let response = forwarder
            .resolve(
                &query(id),
                client,
                namespace,
                Instant::now() + Duration::from_secs(2),
            )
            .await
            .unwrap();
        let decoded = Message::from_vec(&response.encode_public().unwrap()).unwrap();
        assert_eq!(decoded.metadata.id, id);
        assert_eq!(
            decoded.answers[0].data,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 45)))
        );
    }
    for _ in 0..2 {
        assert!(
            timeout(Duration::from_secs(1), observed_rx.recv())
                .await
                .unwrap()
                .is_some()
        );
    }
    assert!(
        timeout(Duration::from_millis(100), observed_rx.recv())
            .await
            .is_err()
    );
    let error = bad
        .resolve(
            &query(6104),
            client,
            namespace,
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap_err();
    assert!(matches!(error, ResolveError::Io(_)), "{error}");
    assert!(
        timeout(Duration::from_millis(100), observed_rx.recv())
            .await
            .is_err()
    );
    stop_tx.send(()).unwrap();
    server.await.unwrap();
}
