use std::sync::Arc;

use rustls::ServerConfig;
use rustls::pki_types::PrivatePkcs8KeyDer;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use super::*;

#[tokio::test]
async fn verifies_https_certificate_trust_and_name() {
    let pair = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let config = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![pair.cert.der().clone()],
        PrivatePkcs8KeyDer::from(pair.signing_key.serialize_der()).into(),
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let acceptor = TlsAcceptor::from(Arc::new(config));
        for expected in [false, false, true] {
            let (stream, _) = listener.accept().await.unwrap();
            let handshake = acceptor.accept(stream).await;
            assert_eq!(handshake.is_ok(), expected);
            if let Ok(stream) = handshake {
                let mut reader = BufReader::new(stream);
                loop {
                    let mut line = String::new();
                    assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                }
                let mut stream = reader.into_inner();
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc")
                    .await
                    .unwrap();
                stream.shutdown().await.unwrap();
            }
        }
    });

    let source = format!("https://localhost:{}/feed", addr.port())
        .parse()
        .unwrap();
    let untrusted = FeedDownloader(
        FeedDownloader::builder(Duration::from_secs(2))
            .resolve("localhost", addr)
            .build()
            .unwrap(),
    );
    assert!(matches!(
        untrusted.fetch(&source, None, 3).await,
        Err(FeedFetchError::Request(_))
    ));

    let root = reqwest::Certificate::from_der(pair.cert.der()).unwrap();
    let trusted = FeedDownloader(
        FeedDownloader::builder(Duration::from_secs(2))
            .resolve("localhost", addr)
            .tls_certs_only([root])
            .build()
            .unwrap(),
    );
    let wrong_name = format!("https://{addr}/feed").parse().unwrap();
    assert!(matches!(
        trusted.fetch(&wrong_name, None, 3).await,
        Err(FeedFetchError::Request(_))
    ));
    assert!(
        matches!(trusted.fetch(&source, None, 3).await.unwrap(), FeedDownload::Downloaded { bytes, .. } if bytes == b"abc")
    );
    server.await.unwrap();
}
