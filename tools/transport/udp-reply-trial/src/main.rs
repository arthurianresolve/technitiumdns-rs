//! S03-UDP-BATCH-002. Linux loopback adapter for the fixed S03 workload.
#![forbid(unsafe_code)]

#[allow(dead_code)]
#[path = "../../../../crates/tdns-transport/src/udp_destination.rs"]
mod udp_destination;

mod reply;

use std::io::{self, IoSliceMut, Write};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::AsRawFd;

use nix::sys::socket::{
    ControlMessageOwned, MsgFlags, MultiHeaders, RecvMsg, SockaddrIn, recvmmsg, recvmsg,
};
use tokio::io::Interest;
use tokio::net::UdpSocket;
use udp_destination::Destination;

const WIDTH: usize = 16;
const SIZE: usize = 4097;

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Copy,
    Reuse,
    InPlace,
    Single,
    Grouped,
}

#[derive(Default)]
struct Counts {
    calls: u64,
    received: u64,
    replied: u64,
    rejected: u64,
    max_batch: usize,
    send_attempts: u64,
    max_send: usize,
    copied_bytes: u64,
}

#[derive(Clone, Copy)]
struct Packet {
    length: usize,
    peer: SockaddrIn,
    local: Ipv4Addr,
    slot: usize,
}

fn metadata(message: RecvMsg<'_, '_, SockaddrIn>, slot: usize) -> io::Result<Option<Packet>> {
    if message.flags.contains(MsgFlags::MSG_TRUNC) {
        return Ok(None);
    }
    let peer = message.address.ok_or(io::ErrorKind::InvalidData)?;
    let local = message
        .cmsgs()?
        .find_map(|control| match control {
            ControlMessageOwned::Ipv4PacketInfo(info) => {
                Some(Ipv4Addr::from(info.ipi_addr.s_addr.to_ne_bytes()))
            }
            _ => None,
        })
        .ok_or(io::ErrorKind::InvalidData)?;
    if !local.is_loopback() || !peer.ip().is_loopback() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(Some(Packet {
        length: message.bytes,
        peer,
        local,
        slot,
    }))
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let mode = match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["recvmsg", "copy"] => Mode::Copy,
        ["recvmmsg", "reuse"] => Mode::Reuse,
        ["recvmmsg", "in-place"] => Mode::InPlace,
        ["recvmmsg", "single"] => Mode::Single,
        ["recvmmsg", "grouped"] => Mode::Grouped,
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    let interfaces = std::fs::read_to_string("/proc/net/dev")?;
    if !interfaces
        .lines()
        .skip(2)
        .map(|l| l.split(':').next().unwrap_or("").trim())
        .eq(["lo"])
    {
        return Err(io::Error::other("requires an isolated loopback namespace"));
    }
    let socket = UdpSocket::bind("0.0.0.0:0").await?;
    let destination = Destination::new(&socket)?;
    let port = socket.local_addr()?.port();
    let width = if mode == Mode::Copy { 1 } else { WIDTH };
    let mut buffers = vec![vec![0u8; SIZE]; width];
    let mut rx = MultiHeaders::preallocate(width, Some(nix::cmsg_space!(libc::in_pktinfo)));
    let mut tx = reply::headers()?;
    let mut payload = Vec::with_capacity(SIZE);
    let mut ready = Vec::with_capacity(WIDTH);
    let mut counts = Counts::default();
    let mut budget = WIDTH;
    println!("127.0.0.1:{port}");
    io::stdout().flush()?;
    loop {
        socket.readable().await?;
        ready.clear();
        let result = socket.try_io(Interest::READABLE, || {
            counts.calls += 1;
            if mode == Mode::Copy {
                let mut control = nix::cmsg_space!(libc::in_pktinfo);
                let mut slices = [IoSliceMut::new(&mut buffers[0])];
                let msg = recvmsg(
                    socket.as_raw_fd(),
                    &mut slices,
                    Some(&mut control),
                    MsgFlags::MSG_DONTWAIT,
                )?;
                ready.extend(metadata(msg, 0)?);
                return Ok(1);
            }
            let mut slices = std::array::from_fn::<_, WIDTH, _>(|_| [IoSliceMut::new(&mut [])]);
            for (iov, buf) in slices.iter_mut().zip(&mut buffers).take(budget) {
                iov[0] = IoSliceMut::new(buf);
            }
            let messages = recvmmsg(
                socket.as_raw_fd(),
                &mut rx,
                &mut slices[..budget],
                MsgFlags::MSG_DONTWAIT,
                None,
            )?;
            let mut total = 0;
            for message in messages {
                ready.extend(metadata(message, total)?);
                total += 1;
            }
            Ok(total)
        });
        let count = match result {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            other => other?,
        };
        counts.max_batch = counts.max_batch.max(count);
        counts.rejected += (count - ready.len()) as u64;
        let mut stop = false;
        ready.retain(|packet| {
            let data = &buffers[packet.slot][..packet.length];
            if data == b"S03-STOP" {
                stop = true;
                return false;
            }
            counts.received += 1;
            if !(12..SIZE).contains(&data.len()) || data[2] & 0x80 != 0 {
                counts.rejected += 1;
                return false;
            }
            true
        });
        for packet in &ready {
            let query = &mut buffers[packet.slot][..packet.length];
            let answer = match mode {
                Mode::Copy | Mode::Reuse => {
                    if mode == Mode::Copy {
                        payload = query.to_vec();
                    } else {
                        payload.clear();
                        payload.extend_from_slice(query);
                    }
                    counts.copied_bytes += packet.length as u64;
                    payload.as_mut_slice()
                }
                _ => query,
            };
            answer[2..4].copy_from_slice(&[0x80, 5]);
            if !matches!(mode, Mode::Single | Mode::Grouped) {
                let local = SocketAddrV4::new(packet.local, port);
                destination
                    .send(
                        &socket,
                        answer,
                        SocketAddrV4::from(packet.peer).into(),
                        local.into(),
                    )
                    .await?;
                counts.replied += 1;
                counts.send_attempts += 1;
                counts.max_send = 1;
            }
        }
        if matches!(mode, Mode::Single | Mode::Grouped) {
            reply::flush(&socket, &mut tx, &mut ready, &buffers, mode, &mut counts).await?;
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
                "calls={calls} received={received} replied={replied} rejected={rejected} max_batch={max_batch} send_attempts={send_attempts} max_send={max_send} copied_bytes={copied_bytes}"
            );
            return Ok(());
        }
        budget -= count;
        if budget == 0 {
            tokio::task::yield_now().await;
            budget = WIDTH;
        }
    }
}
