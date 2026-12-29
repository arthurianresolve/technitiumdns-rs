//! S05-FORWARD-003: preserve the HTTPS origin while authenticating its host.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use hickory_net::h2::HttpsClientStream;
use hickory_net::runtime::TokioRuntimeProvider;
use hickory_net::xfer::{DnsRequestSender, FirstAnswer};
use hickory_proto::op::{DnsRequest, DnsRequestOptions, Message, Query};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use rustls::pki_types::PrivateKeyDer;
use tokio::net::TcpListener;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

#[tokio::test]
async fn s05_forward_003_hickory_h2_keeps_authority_port_separate_from_tls_identity() {
    timeout(Duration::from_secs(10), async {
        for protocol in [&rustls::version::TLS12, &rustls::version::TLS13] {
            for host in ["peer.lab.example.com", "127.0.0.12", "::1"] {
                let pair = rcgen::generate_simple_self_signed(vec![host.to_owned()]).unwrap();
                let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
                let mut roots = rustls::RootCertStore::empty();
                roots.add(pair.cert.der().clone()).unwrap();
                let client_config = rustls::ClientConfig::builder_with_provider(provider.clone())
                    .with_protocol_versions(&[protocol])
                    .unwrap()
                    .with_root_certificates(roots)
                    .with_no_client_auth();
                let mut server_config = rustls::ServerConfig::builder_with_provider(provider)
                    .with_protocol_versions(&[protocol])
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(
                        vec![pair.cert.der().clone()],
                        PrivateKeyDer::try_from(pair.signing_key.serialize_der()).unwrap(),
                    )
                    .unwrap();
                server_config.alpn_protocols = vec![b"h2".to_vec()];
                let acceptor = TlsAcceptor::from(Arc::new(server_config));
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let peer = listener.local_addr().unwrap();
                let authority = if host == "::1" {
                    format!("[{host}]:{}", peer.port())
                } else {
                    format!("{host}:{}", peer.port())
                };
                let server = tokio::spawn(async move {
                    let (tcp, _) = listener.accept().await.unwrap();
                    let tls = acceptor.accept(tcp).await.unwrap();
                    let sni = tls.get_ref().1.server_name().map(str::to_owned);
                    let mut connection = h2::server::handshake(tls).await.unwrap();
                    let (request, mut respond) = connection.accept().await.unwrap().unwrap();
                    let observed_authority = request.uri().authority().unwrap().to_string();
                    assert_eq!(
                        request.uri().path_and_query().unwrap(),
                        "/dns-query?source=test"
                    );
                    let mut body = request.into_body();
                    let mut wire = Vec::new();
                    while let Some(chunk) = body.data().await {
                        wire.extend_from_slice(&chunk.unwrap());
                    }
                    let query = Message::from_vec(&wire).unwrap();
                    let mut reply = query.clone();
                    reply.metadata.message_type = hickory_proto::op::MessageType::Response;
                    reply.add_answer(Record::from_rdata(
                        query.queries[0].name.clone(),
                        60,
                        RData::A(A(Ipv4Addr::new(192, 0, 2, 45))),
                    ));
                    let response = http::Response::builder()
                        .header(http::header::CONTENT_TYPE, "application/dns-message")
                        .body(())
                        .unwrap();
                    let mut send = respond.send_response(response, false).unwrap();
                    send.send_data(bytes::Bytes::from(reply.to_vec().unwrap()), true)
                        .unwrap();
                    // Drive HTTP/2 until the client closes its sender.
                    while connection.accept().await.is_some() {}
                    (sni, observed_authority)
                });
                let mut client = HttpsClientStream::builder(
                    Arc::new(client_config),
                    TokioRuntimeProvider::default(),
                )
                .build(peer, Arc::from(host), Arc::from("/dns-query?source=test"))
                .await
                .unwrap();
                let mut message = Message::query();
                message.add_query(Query::query(
                    Name::from_ascii("authority.example.").unwrap(),
                    RecordType::A,
                ));
                let reply = client
                    .send_message(DnsRequest::new(message, DnsRequestOptions::default()))
                    .first_answer()
                    .await
                    .unwrap();
                assert_eq!(reply.answers.len(), 1);
                drop(client);
                let (sni, observed_authority) = server.await.unwrap();
                assert_eq!(
                    sni.as_deref(),
                    if host == "peer.lab.example.com" {
                        Some(host)
                    } else {
                        None
                    }
                );
                assert_eq!(
                    observed_authority, authority,
                    "{protocol:?}: HTTPS origin must include its non-default port"
                );
            }
        }
    })
    .await
    .unwrap();
}
