use std::{
    collections::HashMap,
    env, io,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use tdns_transport::{ClientRequest, IngressLimits, serve_udp};
use tokio::{
    net::UdpSocket,
    sync::{Notify, mpsc, oneshot},
    time::timeout,
};

fn query(id: u16) -> Vec<u8> {
    [
        id.to_be_bytes().as_slice(),
        b"\x01\0\0\x01\0\0\0\0\0\0\x01x\x07example\0\0\x01\0\x01",
    ]
    .concat()
}

async fn run(mode: &str, bind: &str, destinations: &[&str], client_bind: &str) -> io::Result<()> {
    let socket = UdpSocket::bind(bind).await?;
    let port = socket.local_addr()?.port();
    let destinations = destinations
        .iter()
        .map(|address| format!("{address}:{port}").parse::<SocketAddr>())
        .collect::<Result<Vec<_>, _>>()
        .map_err(io::Error::other)?;
    let client = UdpSocket::bind(client_bind).await?;
    let counts = Arc::new(Mutex::new(HashMap::<SocketAddr, usize>::new()));
    let release_first = Arc::new(Notify::new());
    let (observed, mut dispatches) = mpsc::unbounded_channel();
    let (stop, shutdown) = oneshot::channel();
    let server = tokio::spawn(serve_udp(
        socket,
        IngressLimits::default(),
        {
            let counts = Arc::clone(&counts);
            let release_first = Arc::clone(&release_first);
            move |request: ClientRequest| {
                let counts = Arc::clone(&counts);
                let release_first = Arc::clone(&release_first);
                let observed = observed.clone();
                async move {
                    let id = u16::from_be_bytes([request.payload[0], request.payload[1]]);
                    let listener = request.ingress.listener;
                    *counts.lock().unwrap().entry(listener).or_insert(0) += 1;
                    observed.send((id, listener)).unwrap();
                    if id == 100 {
                        release_first.notified().await;
                    }
                    let mut answer = request.payload;
                    answer[2] |= 0x80;
                    Some(answer)
                }
            }
        },
        async {
            let _ = shutdown.await;
        },
    ));

    for (index, destination) in destinations.iter().enumerate() {
        client
            .send_to(&query(100 + index as u16), destination)
            .await?;
        let expected = (100 + index as u16, *destination);
        if dispatches.recv().await != Some(expected) {
            return Err(io::Error::other("wrong handler destination or request ID"));
        }
    }
    let mut buffer = [0; 128];
    for index in (0..destinations.len()).rev() {
        if index == 0 {
            release_first.notify_one();
        }
        let (length, source) = client.recv_from(&mut buffer).await?;
        if length < 12
            || u16::from_be_bytes([buffer[0], buffer[1]]) != 100 + index as u16
            || source != destinations[index]
        {
            return Err(io::Error::other("wrong reply source or completion order"));
        }
    }
    stop.send(())
        .map_err(|_| io::Error::other("server stopped early"))?;
    server.await.map_err(io::Error::other)??;
    let actual = counts.lock().unwrap().clone();
    let mut expected = HashMap::new();
    for destination in &destinations {
        *expected.entry(*destination).or_insert(0) += 1;
    }
    if actual != expected {
        return Err(io::Error::other("internal destination counts differ"));
    }
    let mut rows = actual.into_iter().collect::<Vec<_>>();
    rows.sort_by_key(|(destination, _)| *destination);
    for (destination, count) in rows {
        println!("{mode}\t{destination}\t{count}");
    }
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let outer = env::args()
        .nth(1)
        .ok_or_else(|| io::Error::other("missing outer network namespace"))?;
    if std::fs::read_link("/proc/self/ns/net")?.to_string_lossy() == outer {
        return Err(io::Error::other("private network namespace required"));
    }
    timeout(Duration::from_secs(8), async {
        run(
            "wildcard4",
            "0.0.0.0:0",
            &["127.0.0.2", "127.0.0.3"],
            "127.0.0.1:0",
        )
        .await?;
        run(
            "concrete4",
            "127.0.0.2:0",
            &["127.0.0.2", "127.0.0.2"],
            "127.0.0.1:0",
        )
        .await?;
        run("wildcard6", "[::]:0", &["[::1]", "[fe80::53%1]"], "[::1]:0").await
    })
    .await
    .map_err(io::Error::other)?
}
