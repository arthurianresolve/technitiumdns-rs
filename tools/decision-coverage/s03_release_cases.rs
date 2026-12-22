//! Development-only, single-evaluation S03 transport cases.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use tdns_transport::{OutboundSources, TlsTrust};
use tokio::net::TcpListener;
use tokio::runtime::Builder;
use tokio::time::{Instant, timeout};

fn deadline_case(expired: bool) -> io::Result<()> {
    let runtime = Builder::new_current_thread().enable_all().build()?;
    runtime.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:54099").await?;
        let peer: SocketAddr = listener.local_addr()?;
        let deadline = if expired {
            Instant::now() - Duration::from_secs(1)
        } else {
            Instant::now() + Duration::from_secs(2)
        };
        let result = OutboundSources::default().connect_tcp(peer, deadline).await;
        if expired {
            let error = result.expect_err("expired connection was accepted");
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert!(
                timeout(Duration::from_millis(100), listener.accept())
                    .await
                    .is_err()
            );
            println!("S03-EGRESS-DEADLINE-002 timeout no-connection {peer}");
        } else {
            let client = result.expect("fresh connection failed");
            let (_, observed_peer) = timeout(Duration::from_secs(1), listener.accept())
                .await
                .expect("connection was not accepted")?;
            assert_eq!(observed_peer, client.local_addr()?);
            println!("S03-EGRESS-DEADLINE-001 connected {peer}");
        }
        Ok(())
    })
}

fn tls_case(pem: &[u8], required: bool) -> io::Result<()> {
    let trust = if required {
        TlsTrust::from_pem_requiring_hybrid(pem)?
    } else {
        TlsTrust::from_pem(pem)?
    };
    let digest = trust.digest();
    let runtime = Builder::new_current_thread().enable_all().build()?;
    let peer = "127.0.0.1:54100".parse().expect("fixed loopback peer");
    for mode in ["tls12", "classical13"] {
        let handshake = runtime.block_on(trust.connect(
            OutboundSources::default(),
            peer,
            "s03-coverage.invalid",
            Instant::now() + Duration::from_secs(2),
        ));
        if required {
            assert!(handshake.is_err(), "hybrid requirement accepted {mode}");
        } else {
            handshake.unwrap_or_else(|_| panic!("default policy rejected trusted {mode} peer"));
        }
    }
    print!(
        "S03-TLS-POLICY-00{} {} {} digest ",
        if required { 2 } else { 1 },
        if required {
            "rejected-tls12"
        } else {
            "accepted-tls12"
        },
        if required {
            "rejected-classical13"
        } else {
            "accepted-classical13"
        }
    );
    for byte in digest {
        print!("{byte:02x}");
    }
    println!();
    Ok(())
}

fn main() -> io::Result<()> {
    let mut args = std::env::args().skip(1);
    let case = args.next().expect("case ID required");
    let pem = args.next();
    assert!(args.next().is_none(), "unexpected arguments");
    match case.as_str() {
        "S03-EGRESS-DEADLINE-001" => deadline_case(false),
        "S03-EGRESS-DEADLINE-002" => deadline_case(true),
        "S03-TLS-POLICY-001" => tls_case(&std::fs::read(pem.expect("PEM path required"))?, false),
        "S03-TLS-POLICY-002" => tls_case(&std::fs::read(pem.expect("PEM path required"))?, true),
        _ => panic!("unknown case ID: {case}"),
    }
}
