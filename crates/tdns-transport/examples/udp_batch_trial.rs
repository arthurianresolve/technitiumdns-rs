//! S03-UDP-BATCH-001: isolated adapter experiment, never a daemon listener.
//! The baseline uses recvmsg; the candidate uses nonblocking recvmmsg, at most
//! 16 packets per turn. Both use the production destination-aware send adapter.
#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
// Import the existing send adapter unchanged; this probe supplies both receive variants.
#[allow(dead_code)]
#[path = "../src/udp_destination.rs"]
mod udp_destination;

#[cfg(target_os = "linux")]
mod trial {
    use std::io::{self, IoSliceMut, Write};
    use std::net::{IpAddr, SocketAddr};
    use std::os::fd::AsRawFd;

    use nix::sys::socket::{
        ControlMessageOwned, MsgFlags, MultiHeaders, RecvMsg, SockaddrStorage, recvmmsg, recvmsg,
    };
    use tokio::io::Interest;
    use tokio::net::UdpSocket;

    use super::udp_destination::Destination;

    const SIZE: usize = 4097;
    const BATCH: usize = 16;

    #[derive(Default)]
    struct Counts {
        calls: u64,
        received: u64,
        replied: u64,
        rejected: u64,
        buffers: u64,
        max_batch: usize,
    }
    struct Packet {
        length: usize,
        peer: SocketAddr,
        local: SocketAddr,
    }

    fn metadata(message: RecvMsg<'_, '_, SockaddrStorage>, port: u16) -> io::Result<Packet> {
        if message
            .flags
            .intersects(MsgFlags::MSG_TRUNC | MsgFlags::MSG_CTRUNC)
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let peer = message
            .address
            .as_ref()
            .and_then(|a| a.as_sockaddr_in())
            .map(|a| SocketAddr::from(*a))
            .ok_or(io::ErrorKind::InvalidData)?;
        let mut local = None;
        for control in message.cmsgs()? {
            if let ControlMessageOwned::Ipv4PacketInfo(info) = control {
                local = Some(SocketAddr::new(
                    IpAddr::V4(info.ipi_addr.s_addr.to_ne_bytes().into()),
                    port,
                ));
            }
        }
        let local = local.ok_or(io::ErrorKind::InvalidData)?;
        if !local.ip().is_loopback() || !peer.ip().is_loopback() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Packet {
            length: message.bytes,
            peer,
            local,
        })
    }

    pub async fn run() -> io::Result<()> {
        let args: Vec<_> = std::env::args().skip(1).collect();
        if args.len() != 2
            || !["recvmsg", "recvmmsg"].contains(&args[0].as_str())
            || !["copy", "reuse"].contains(&args[1].as_str())
        {
            return Err(io::Error::other(
                "usage: udp_batch_trial recvmsg|recvmmsg copy|reuse",
            ));
        }
        let interfaces = std::fs::read_to_string("/proc/net/dev")?;
        let names: Vec<_> = interfaces
            .lines()
            .skip(2)
            .filter_map(|line| line.split_once(':').map(|(name, _)| name.trim()))
            .collect();
        if names != ["lo"] {
            return Err(io::Error::other(
                "requires an isolated network namespace containing only lo",
            ));
        }
        let batching = args[0] == "recvmmsg";
        let reuse = args[1] == "reuse";
        let width = if batching { BATCH } else { 1 };
        let socket = UdpSocket::bind("0.0.0.0:0").await?;
        let destination = Destination::new(&socket)?;
        let port = socket.local_addr()?.port();
        let mut buffers: [Vec<u8>; BATCH] = std::array::from_fn(|index| {
            if index < width {
                vec![0; SIZE]
            } else {
                Vec::new()
            }
        });
        let ancillary = nix::cmsg_space!(libc::in_pktinfo);
        let mut headers = MultiHeaders::<SockaddrStorage>::preallocate(width, Some(ancillary));
        let mut payload = if reuse {
            Vec::with_capacity(SIZE)
        } else {
            Vec::new()
        };
        let mut counts = Counts {
            buffers: (width + usize::from(reuse)) as u64,
            ..Counts::default()
        };
        println!("127.0.0.1:{port}");
        io::stdout().flush()?;
        let mut processed_in_turn = 0;
        loop {
            socket.readable().await?;
            let result = socket.try_io(Interest::READABLE, || {
                counts.calls += 1;
                let mut packets: [Option<io::Result<Packet>>; BATCH] =
                    std::array::from_fn(|_| None);
                let mut count = 0;
                if batching {
                    let mut slices = buffers.each_mut().map(|buffer| [IoSliceMut::new(buffer)]);
                    for (index, message) in recvmmsg(
                        socket.as_raw_fd(),
                        &mut headers,
                        slices[..width.min(BATCH - processed_in_turn)].iter_mut(),
                        MsgFlags::MSG_DONTWAIT,
                        None,
                    )?
                    .enumerate()
                    {
                        packets[index] = Some(metadata(message, port));
                        count += 1;
                    }
                } else {
                    let mut ancillary = nix::cmsg_space!(libc::in_pktinfo);
                    let mut slices = [IoSliceMut::new(&mut buffers[0])];
                    let message = recvmsg::<SockaddrStorage>(
                        socket.as_raw_fd(),
                        &mut slices,
                        Some(&mut ancillary),
                        MsgFlags::MSG_DONTWAIT,
                    )?;
                    packets[0] = Some(metadata(message, port));
                    count = 1;
                }
                Ok((packets, count))
            });
            let (packets, count) = match result {
                Ok(packets) => packets,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error) => return Err(error),
            };
            counts.max_batch = counts.max_batch.max(count);
            for (index, packet) in packets.into_iter().take(count).enumerate() {
                let packet = match packet.expect("initialized receive result") {
                    Ok(packet) => packet,
                    Err(_) => {
                        counts.rejected += 1;
                        continue;
                    }
                };
                let query = &buffers[index][..packet.length];
                if query == b"S03-STOP" {
                    println!(
                        "calls={} received={} replied={} rejected={} payload_buffer_constructions={} max_batch={} retained_payload_capacity={}",
                        counts.calls,
                        counts.received,
                        counts.replied,
                        counts.rejected,
                        counts.buffers,
                        counts.max_batch,
                        if reuse { payload.capacity() } else { 0 }
                    );
                    return Ok(());
                }
                counts.received += 1;
                if !(12..SIZE).contains(&query.len()) || query[2] & 0x80 != 0 {
                    counts.rejected += 1;
                    continue;
                }
                if reuse {
                    payload.clear();
                    payload.extend_from_slice(query);
                } else {
                    payload = query.to_vec();
                    counts.buffers += 1;
                }
                payload[2] = 0x80;
                payload[3] = 5;
                destination
                    .send(&socket, &payload, packet.peer, packet.local)
                    .await?;
                counts.replied += 1;
            }
            // Give both variants the same 16-packet scheduling budget.
            processed_in_turn += count;
            if processed_in_turn == BATCH {
                tokio::task::yield_now().await;
                processed_in_turn = 0;
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[tokio::main(flavor = "current_thread")]
async fn main() -> std::io::Result<()> {
    trial::run().await
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("Linux adapter experiment only");
    std::process::exit(1);
}
