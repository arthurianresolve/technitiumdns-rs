//! Development-only listener TLS version selection cases.

use std::io::{self, Write};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tdns_transport::{IngressLimits, QuicListener, QuicProtocol, TlsIdentity,
                     TlsKeyExchangePolicy, serve_dot};
use tokio::net::TcpListener;

fn main() -> io::Result<()> {
    let mut args = std::env::args().skip(1);
    let case = args.next().expect("case required");
    let certificate = std::fs::read(args.next().expect("certificate required"))?;
    let key = std::fs::read(args.next().expect("key required"))?;
    assert!(args.next().is_none(), "unexpected argument");
    let policy = if case == "dot-required" {
        TlsKeyExchangePolicy::RequireHybrid
    } else {
        TlsKeyExchangePolicy::ProviderDefault
    };
    let identity = TlsIdentity::from_pem_with_policy(&certificate, &key, policy)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async move {
        match case.as_str() {
            "doq-default" => {
                let addr: SocketAddr = "127.0.0.1:0".parse().expect("fixed loopback address");
                let listener = QuicListener::bind(addr, QuicProtocol::Doq,
                                                  &identity, IngressLimits::default())?;
                let bound = listener.local_addr()?;
                assert!(bound.ip().is_loopback() && bound.port() != 0);
                println!("doq-default bound {bound}");
            }
        "dot-default" | "dot-required" | "dot-bad-client" | "dot-timeout" => {
                let listener = TcpListener::bind("127.0.0.1:54102").await?;
                let handled = Arc::new(AtomicUsize::new(0));
                let count = Arc::clone(&handled);
            let limits = if case == "dot-timeout" {
                IngressLimits {
                    frame_timeout: Duration::from_millis(100),
                    ..IngressLimits::default()
                }
            } else {
                IngressLimits::default()
            };
                println!("ready {case}");
                io::stdout().flush()?;
            serve_dot(listener, &identity, limits,
                          move |_| {
                              count.fetch_add(1, Ordering::Relaxed);
                              async { None::<Vec<u8>> }
                          },
                tokio::time::sleep(Duration::from_secs(2))).await?;
                println!("stopped {case} handled {}", handled.load(Ordering::Relaxed));
            }
            _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, "unknown case")),
        }
        Ok(())
    })
}
