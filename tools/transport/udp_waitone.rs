//! Linux-only experiment. A dedicated receive loop sleeps for the first
//! datagram, then takes only packets already queued, up to the fairness cap.
use std::io::{self, IoSlice, IoSliceMut, Write};
use std::net::UdpSocket;
use std::os::fd::AsRawFd;
use std::time::Duration;

use nix::sys::socket::{
    ControlMessage, MsgFlags, MultiHeaders, SockaddrIn, getsockopt, recvmmsg, sendmsg, setsockopt,
    sockopt,
};

use super::{Counts, SIZE, WIDTH, metadata};

pub(super) fn run() -> io::Result<()> {
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    setsockopt(&socket, sockopt::Ipv4PacketInfo, &true)?;
    let queue = getsockopt(&socket, sockopt::RcvBuf)?;
    if queue != 212_992 {
        return Err(io::Error::other("unexpected effective listener queue"));
    }
    socket.set_read_timeout(Some(Duration::from_millis(100)))?;
    let mut headers =
        MultiHeaders::<SockaddrIn>::preallocate(WIDTH, Some(nix::cmsg_space!(libc::in_pktinfo)));
    let mut buffers = [[0u8; SIZE]; WIDTH];
    let mut payload = Vec::with_capacity(SIZE);
    let mut counts = Counts::default();
    let mut singletons = 0u64;
    let mut timeouts = 0u64;
    println!("127.0.0.1:{}", socket.local_addr()?.port());
    io::stdout().flush()?;
    loop {
        counts.calls += 1;
        let mut slices = buffers.each_mut().map(|b| [IoSliceMut::new(b)]);
        let messages = match recvmmsg(
            socket.as_raw_fd(),
            &mut headers,
            &mut slices,
            MsgFlags::MSG_WAITFORONE,
            None,
        ) {
            Ok(messages) => messages,
            Err(nix::errno::Errno::EAGAIN) => {
                timeouts += 1;
                continue;
            }
            Err(nix::errno::Errno::EINTR) => continue,
            Err(error) => return Err(error.into()),
        };
        let mut ready = [None; WIDTH];
        let mut length = 0;
        for message in messages {
            ready[length] = metadata(message, length)?;
            length += 1;
        }
        counts.max_batch = counts.max_batch.max(length);
        singletons += u64::from(length == 1);
        let mut stop = false;
        for packet in &ready[..length] {
            let Some(packet) = packet else {
                counts.rejected += 1;
                continue;
            };
            let query = &buffers[packet.slot][..packet.length];
            if query == b"S03-STOP" {
                stop = true;
                continue;
            }
            counts.received += 1;
            if !(12..SIZE).contains(&query.len()) || query[2] & 0x80 != 0 {
                counts.rejected += 1;
                continue;
            }
            payload.clear();
            payload.extend_from_slice(query);
            counts.copied_bytes += packet.length as u64;
            payload[2..4].copy_from_slice(&[0x80, 5]);
            let source = libc::in_addr {
                s_addr: u32::from_ne_bytes(packet.local.octets()),
            };
            let info = libc::in_pktinfo {
                ipi_ifindex: 0,
                ipi_spec_dst: source,
                ipi_addr: source,
            };
            counts.send_attempts += 1;
            let sent = sendmsg(
                socket.as_raw_fd(),
                &[IoSlice::new(&payload)],
                &[ControlMessage::Ipv4PacketInfo(&info)],
                MsgFlags::MSG_DONTWAIT,
                Some(&packet.peer),
            )?;
            if sent != payload.len() {
                return Err(io::ErrorKind::WriteZero.into());
            }
            counts.replied += 1;
            counts.max_send = 1;
        }
        if stop {
            let Counts {
                calls,
                received,
                replied,
                rejected,
                max_batch,
                send_attempts,
                max_send,
                copied_bytes,
            } = counts;
            println!(
                "singletons={singletons} timeouts={timeouts} queue={queue} calls={calls} received={received} replied={replied} rejected={rejected} max_batch={max_batch} send_attempts={send_attempts} max_send={max_send} copied_bytes={copied_bytes}"
            );
            return Ok(());
        }
    }
}
