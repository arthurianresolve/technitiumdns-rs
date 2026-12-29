//! Deadline-bounded blocking UDP observation for daemon integration fixtures.

use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

/// Receive on a private blocking fixture socket without extending its deadline.
/// A final nonblocking read observes queued data even if the last signal used
/// the remaining budget. Restore the caller's timeout before returning.
pub(super) fn recv_for(
    client: &UdpSocket,
    packet: &mut [u8],
    budget: Duration,
) -> std::io::Result<(usize, SocketAddr)> {
    let previous = client.read_timeout()?;
    let deadline = Instant::now() + budget;
    let received = loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let received = if remaining.is_zero() {
            client.set_nonblocking(true)?;
            let received = client.recv_from(packet);
            client.set_nonblocking(false)?;
            received
        } else {
            client.set_read_timeout(Some(remaining))?;
            client.recv_from(packet)
        };
        match received {
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            received => break received,
        }
    };
    client.set_read_timeout(previous)?;
    received
}
