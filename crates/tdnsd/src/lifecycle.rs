use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio::time::timeout;

const MAX_CONNECTIONS: usize = 32;
const MAX_REQUEST_BYTES: usize = 2048;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(3);
const SHUTDOWN_GRACE: Duration = Duration::from_millis(250);
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

#[derive(Clone, Copy, Debug)]
pub struct Config {
    admin_addr: SocketAddr,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            admin_addr: (Ipv4Addr::LOCALHOST, 8053).into(),
        }
    }
}

impl Config {
    pub fn with_admin(admin_addr: SocketAddr) -> io::Result<Self> {
        if !admin_addr.ip().is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "administration requires a loopback address",
            ));
        }
        Ok(Self { admin_addr })
    }

    pub fn admin_addr(self) -> SocketAddr {
        self.admin_addr
    }
}

pub async fn serve(listener: TcpListener, shutdown: impl Future<Output = ()>) -> io::Result<()> {
    managed(listener, shutdown, None).await
}
#[cfg(feature = "dnscrypt")]
type Access = crate::crypt_admin::Access;
#[cfg(not(feature = "dnscrypt"))]
type Access = ();
pub(crate) async fn managed(
    listener: TcpListener,
    shutdown: impl Future<Output = ()>,
    access: Option<std::sync::Arc<Access>>,
) -> io::Result<()> {
    let mut tasks = JoinSet::new();
    tokio::pin!(shutdown);
    let mut retry_at = tokio::time::Instant::now();
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => break,
            Some(result) = tasks.join_next(), if !tasks.is_empty() => result.map_err(io::Error::other)?,
            incoming = async {
                tokio::time::sleep_until(retry_at).await;
                listener.accept().await
            }, if tasks.len() < MAX_CONNECTIONS => match incoming {
                Ok((stream, _)) => {
                    let access = access.clone();
                    tasks.spawn(async move {
                        let _ = timeout(REQUEST_TIMEOUT, respond(stream, access)).await;
                    });
                }
                Err(error) => {
                    eprintln!("tdnsd: administration accept failed: {error}");
                    retry_at = tokio::time::Instant::now() + ACCEPT_BACKOFF;
                }
            },
        }
    }
    drop(listener);
    let drained = timeout(SHUTDOWN_GRACE, async {
        while let Some(result) = tasks.join_next().await {
            result.map_err(io::Error::other)?;
        }
        Ok(())
    })
    .await;
    match drained {
        Ok(result) => result,
        Err(_) => {
            tasks.shutdown().await;
            Ok(())
        }
    }
}

async fn respond(mut stream: TcpStream, _access: Option<std::sync::Arc<Access>>) -> io::Result<()> {
    let mut request = zeroize::Zeroizing::new([0; MAX_REQUEST_BYTES]);
    let mut used = 0;
    while used < request.len() {
        let start = used.saturating_sub(3);
        let count = stream.read(&mut request[used..]).await?;
        if count == 0 {
            return Ok(());
        }
        used += count;
        if request[start..used].windows(4).any(|w| w == b"\r\n\r\n") {
            #[cfg(feature = "dnscrypt")]
            if let Some(access) = _access
                && let Some(reply) = access.respond(&request[..used], stream.local_addr()?).await
            {
                stream.write_all(&reply).await?;
                return stream.shutdown().await;
            }
            let readiness_request = request[..used].starts_with(b"GET /healthz HTTP/1.1\r\n")
                || request[..used].starts_with(b"GET /healthz HTTP/1.0\r\n");
            let reply: &[u8] = if readiness_request {
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n"
            } else {
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            };
            stream.write_all(reply).await?;
            return stream.shutdown().await;
        }
    }
    stream
        .write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_admin_address_is_ipv4_loopback() {
        assert_eq!(
            Config::default().admin_addr(),
            "127.0.0.1:8053".parse().unwrap()
        );
        assert!(Config::with_admin("[::1]:0".parse().unwrap()).is_ok());
    }

    #[tokio::test]
    async fn admission_waits_for_an_available_slot() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, wait) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(serve(listener, async {
            let _ = wait.await;
        }));
        timeout(Duration::from_secs(2), async {
            let mut active = Vec::new();
            for _ in 0..MAX_CONNECTIONS {
                let mut client = TcpStream::connect(addr).await.unwrap();
                client
                    .write_all(b"GET /healthz HTTP/1.1\r\n")
                    .await
                    .unwrap();
                active.push(client);
            }
            let mut queued = TcpStream::connect(addr).await.unwrap();
            queued
                .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();
            let mut first_byte = [0];
            assert!(
                timeout(
                    Duration::from_millis(100),
                    queued.read_exact(&mut first_byte)
                )
                .await
                .is_err()
            );
            drop(active.pop());
            let mut reply = String::new();
            queued.read_to_string(&mut reply).await.unwrap();
            assert!(reply.starts_with("HTTP/1.1 200 OK"));
            stop.send(()).unwrap();
            server.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }
}
