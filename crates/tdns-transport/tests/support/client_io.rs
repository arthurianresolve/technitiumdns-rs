//! Authenticated loopback clients shared by admission and daemon cases.
use bytes::Bytes;
use h2::client::{ResponseFuture, SendRequest};
use http::{Request, StatusCode};
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;
use tdns_transport::{DotStream, OutboundSources, TlsTrust};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout};

const WINDOW: Duration = Duration::from_secs(5);
fn sources(ip: Ipv4Addr) -> OutboundSources {
    OutboundSources::new(Some(ip), None)
        .unwrap()
        .including_loopback()
}
pub(crate) async fn dot(trust: &TlsTrust, peer: SocketAddr, client: Ipv4Addr) -> DotStream {
    trust
        .connect(sources(client), peer, "localhost", Instant::now() + WINDOW)
        .await
        .unwrap()
}
pub(crate) async fn send(stream: &mut DotStream, wire: &[u8]) {
    stream
        .write_u16(u16::try_from(wire.len()).unwrap())
        .await
        .unwrap();
    stream.write_all(wire).await.unwrap();
    stream.flush().await.unwrap();
}
pub(crate) async fn receive(stream: &mut DotStream) -> Vec<u8> {
    timeout(WINDOW, async {
        let length = stream.read_u16().await.unwrap();
        let mut wire = vec![0; usize::from(length)];
        stream.read_exact(&mut wire).await.unwrap();
        wire
    })
    .await
    .unwrap()
}

pub(crate) struct H2Client {
    sender: SendRequest<Bytes>,
    _driver: JoinSet<Result<(), h2::Error>>,
}
impl H2Client {
    pub(crate) async fn connect(trust: &TlsTrust, peer: SocketAddr, client: Ipv4Addr) -> Self {
        let stream = trust
            .connect_doh(sources(client), peer, "localhost", Instant::now() + WINDOW)
            .await
            .unwrap();
        let (sender, connection) = h2::client::handshake(stream).await.unwrap();
        let mut driver = JoinSet::new();
        driver.spawn(connection);
        Self {
            sender,
            _driver: driver,
        }
    }
    pub(crate) async fn begin(&self, wire: &[u8]) -> ResponseFuture {
        let mut sender = self.sender.clone().ready().await.unwrap();
        let request = Request::post("https://localhost/dns-query")
            .header("content-type", "application/dns-message")
            .header("accept", "application/dns-message")
            .header("content-length", wire.len())
            .body(())
            .unwrap();
        let (reply, mut body) = sender.send_request(request, false).unwrap();
        body.send_data(Bytes::copy_from_slice(wire), true).unwrap();
        reply
    }
    pub(crate) async fn response(reply: ResponseFuture) -> (StatusCode, Vec<u8>) {
        timeout(WINDOW, async {
            let response = reply.await.unwrap();
            let status = response.status();
            let mut body = response.into_body();
            let mut wire = Vec::new();
            while let Some(chunk) = body.data().await {
                let chunk = chunk.unwrap();
                wire.extend_from_slice(&chunk);
                assert!(wire.len() <= 4096);
                body.flow_control().release_capacity(chunk.len()).unwrap();
            }
            (status, wire)
        })
        .await
        .unwrap()
    }
}
