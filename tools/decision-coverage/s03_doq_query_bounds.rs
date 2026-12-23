//! Exercise the public DoQ preflight with one call and an independent UDP observer.
use std::env;
use std::future::Future;
use std::io::{self, ErrorKind};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use tdns_transport::{DoqEndpoint, DoqPool, DoqTrust, OutboundSources, exchange_doq};
use tokio::net::UdpSocket;
use tokio::time::{Instant, timeout};

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let [mode, case, pem]: [String; 3] =
        env::args().skip(1).collect::<Vec<_>>().try_into().unwrap();
    let (length, id, expired) = match case.as_str() {
        "empty" => (0, 0, false),
        "short" => (11, 0, false),
        "minimum" => (12, 0, false),
        "maximum" => (65535, 0, false),
        "oversized" => (65536, 0, false),
        "id-low" => (12, 1_u16, false),
        "id-high" => (12, 256, false),
        "expired-id" => (12, 1, true),
        "expired" => (12, 0, true),
        _ => panic!("unknown case"),
    };
    let mut query = vec![0; length];
    if id != 0 {
        query[..2].copy_from_slice(&id.to_be_bytes());
    }
    let observer = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).await?;
    let trust = DoqTrust::from_pem(&std::fs::read(pem)?)?;
    let endpoint = DoqEndpoint {
        trust: &trust,
        sources: OutboundSources::default(),
        peer: observer.local_addr()?,
        name: "localhost",
    };
    let deadline = if expired {
        Instant::now()
    } else {
        Instant::now() + Duration::from_secs(8)
    };
    let pool = DoqPool::default();
    let exchange = async {
        match mode.as_str() {
            "one-shot" => {
                exchange_doq(
                    &trust,
                    endpoint.sources,
                    endpoint.peer,
                    endpoint.name,
                    &query,
                    deadline,
                )
                .await
            }
            "pooled" => pool.exchange((), endpoint, &query, deadline).await,
            _ => panic!("unknown DoQ mode"),
        }
    };
    tokio::pin!(exchange);
    let mut buf = [0; 2048];
    match case.as_str() {
        "minimum" | "maximum" => {
            // Stop at the first datagram. The observer never completes a handshake.
            tokio::select! {
                result = &mut exchange => panic!("completed before peer contact: {result:?}"),
                result = timeout(Duration::from_secs(5), observer.recv(&mut buf)) => {
                    assert!(result?? > 0);
                }
            }
            println!("{mode} {case} contacted");
        }
        _ => {
            // These guards precede pool checkout and all async network work.
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            let std::task::Poll::Ready(result) = exchange.as_mut().poll(&mut cx) else {
                panic!("rejected input yielded");
            };
            let kind = result.unwrap_err().kind();
            assert_eq!(
                kind,
                if case == "expired" {
                    ErrorKind::TimedOut
                } else {
                    ErrorKind::InvalidData
                }
            );
            assert!(
                timeout(Duration::from_millis(50), observer.recv(&mut buf))
                    .await
                    .is_err(),
                "rejected input contacted the peer"
            );
            println!("{mode} {case} {kind:?} silent");
        }
    }
    Ok(())
}
