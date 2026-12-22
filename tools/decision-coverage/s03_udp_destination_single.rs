//! Development-only, single-invocation UDP destination cases.
use std::io;
use std::net::SocketAddr;

#[path = "../../crates/tdns-transport/src/udp_destination.rs"]
mod udp_destination;

use tokio::net::UdpSocket;
use udp_destination::Destination;

fn main() -> io::Result<()> {
    let (wildcard, truncated) = match std::env::args().nth(1).as_deref() {
        Some("wildcard") => (true, false),
        Some("concrete") => (false, false),
        Some("truncated") => (true, true),
        _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, "case required")),
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async move {
        let binding = if wildcard { "0.0.0.0:0" } else { "127.0.0.1:0" };
        let socket = UdpSocket::bind(binding).await?;
        let destination = Destination::new(&socket)?;
        let client = UdpSocket::bind("127.0.0.1:0").await?;
        let port = socket.local_addr()?.port();
        let addressed: SocketAddr = format!("127.0.0.1:{port}").parse().map_err(|error| {
            io::Error::new(io::ErrorKind::InvalidInput, error)
        })?;
        let oversized = [b'x'; 32];
        client.send_to(if truncated { &oversized[..] } else { &b"one"[..] }, addressed).await?;
        let mut buffer = [0; 16];
        if truncated {
            let error = destination.receive(&socket, &mut buffer).await.unwrap_err();
            if error.kind() != io::ErrorKind::InvalidData {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "wrong truncation error"));
            }
            println!("truncated rejected oversized packet");
            return Ok(());
        }
        let (length, peer, local) = destination.receive(&socket, &mut buffer).await?;
        if &buffer[..length] != b"one" || peer != client.local_addr()?
            || local != addressed
        {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "destination differs"));
        }
        println!("{} received one packet from {peer} at {local}",
                 if wildcard { "wildcard" } else { "concrete" });
        Ok(())
    })
}
