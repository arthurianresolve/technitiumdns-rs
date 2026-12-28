//! Loopback-only in-place replies across a single bounded epoll wake-up.
//! The kernel chooses a queue for each datagram, even within a busy flow.
use std::io::{self, IoSlice, IoSliceMut, Write};
use std::os::fd::AsRawFd;
use std::time::Instant;

use nix::sys::socket::{
    ControlMessage, MsgFlags, MultiHeaders, SockaddrIn, getsockopt, recvmmsg, sendmmsg, sockopt,
};

use super::{Counts, Mode, Packet, SIZE, WIDTH, metadata, poll, reply, shards};

pub(super) fn run() -> io::Result<()> {
    let group = shards::listeners()?;
    let queue = getsockopt(&group[0], sockopt::RcvBuf)?;
    let mut listener = shards::Ready::new(&group)?;
    let mut by_socket = [0u64; shards::COUNT];
    let mut headers =
        MultiHeaders::<SockaddrIn>::preallocate(WIDTH, Some(nix::cmsg_space!(libc::in_pktinfo)));
    let mut buffers = [[0u8; SIZE]; WIDTH];
    let mut outbound = reply::headers()?;
    let mut ready = Vec::with_capacity(WIDTH);
    let mut counts = Counts::default();
    let mut rounds = 0u64;
    let mut max_read = 0;
    let mut singletons = 0u64;
    let mut budget = poll::Budget::new(Instant::now());
    let mut polls = 0u64;
    let mut hits = 0u64;
    let mut timeouts = 0u64;
    println!("127.0.0.1:{}", group[0].local_addr()?.port());
    io::stdout().flush()?;
    loop {
        let polling = budget.active(Instant::now());
        polls += u64::from(polling);
        let Some(mut index) = listener.take(polling)? else {
            if polling {
                std::hint::spin_loop();
            } else {
                budget.reset();
                timeouts += 1;
            }
            continue;
        };
        ready.clear();
        let mut length = 0;
        // Each read owns a disjoint suffix. A truncated datagram still uses
        // a slot and counts towards the 16-packet fairness limit.
        loop {
            let mut slices = buffers.each_mut().map(|b| [IoSliceMut::new(b)]);
            let socket = &group[index];
            counts.calls += 1;
            let messages = match recvmmsg(
                socket.as_raw_fd(),
                &mut headers,
                &mut slices[length..],
                MsgFlags::MSG_DONTWAIT,
                None,
            ) {
                Ok(messages) => messages,
                Err(nix::errno::Errno::EAGAIN | nix::errno::Errno::EINTR) => break,
                Err(error) => return Err(error.into()),
            };
            let start = length;
            for message in messages {
                if let Some(packet) = metadata(message, length)? {
                    ready.push(packet);
                } else {
                    counts.rejected += 1;
                }
                length += 1;
            }
            by_socket[index] += (length - start) as u64;
            max_read = max_read.max(length - start);
            if length == WIDTH {
                break;
            }
            let Some(next) = listener.pending()? else {
                break;
            };
            index = next;
        }
        if length == 0 {
            continue;
        }
        rounds += 1;
        hits += u64::from(polling);
        counts.max_batch = counts.max_batch.max(length);
        singletons += u64::from(length == 1);
        let stop = prepare(&mut ready, &mut buffers, &mut counts);
        flush(&group[0], &mut outbound, &mut ready, &buffers, &mut counts)?;
        budget.after_reply(Instant::now(), length);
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
            for (index, count) in by_socket.iter().enumerate() {
                print!("rx{index}={count} ");
            }
            println!(
                "rounds={rounds} max_read={max_read} polls={polls} hits={hits} singletons={singletons} timeouts={timeouts} queue={queue} calls={calls} received={received} replied={replied} rejected={rejected} max_batch={max_batch} send_attempts={send_attempts} max_send={max_send} copied_bytes={copied_bytes}"
            );
            return Ok(());
        }
    }
}

/// Every socket shares the same bound port. Preserve the queried local IP
/// with packet info, and retry only the uncommitted suffix of a partial send.
fn flush(
    socket: &std::net::UdpSocket,
    headers: &mut MultiHeaders<SockaddrIn>,
    mut pending: &mut [Packet],
    buffers: &[[u8; SIZE]; WIDTH],
    counts: &mut Counts,
) -> io::Result<()> {
    while !pending.is_empty() {
        let length = reply::group(pending, Mode::Grouped);
        let (mut packets, rest) = pending.split_at_mut(length);
        let source = libc::in_addr {
            s_addr: u32::from_ne_bytes(packets[0].local.octets()),
        };
        let info = libc::in_pktinfo {
            ipi_ifindex: 0,
            ipi_spec_dst: source,
            ipi_addr: source,
        };
        while !packets.is_empty() {
            let mut addresses = [None; WIDTH];
            let mut slices = [[IoSlice::new(&[])]; WIDTH];
            for (i, packet) in packets.iter().enumerate() {
                addresses[i] = Some(packet.peer);
                slices[i] = [IoSlice::new(&buffers[packet.slot][..packet.length])];
            }
            counts.send_attempts += 1;
            let sent = sendmmsg(
                socket.as_raw_fd(),
                headers,
                &slices[..packets.len()],
                &addresses[..packets.len()],
                [ControlMessage::Ipv4PacketInfo(&info)],
                MsgFlags::MSG_DONTWAIT,
            )?;
            let sent = reply::progress(packets, sent.map(|message| message.bytes))?;
            counts.replied += sent as u64;
            counts.max_send = counts.max_send.max(sent);
            packets = &mut packets[sent..];
        }
        pending = rest;
    }
    Ok(())
}

/// Keep the original receive slot when removing probes and malformed frames.
fn prepare(
    ready: &mut Vec<Packet>,
    buffers: &mut [[u8; SIZE]; WIDTH],
    counts: &mut Counts,
) -> bool {
    let mut stop = false;
    ready.retain(|packet| {
        let query = &mut buffers[packet.slot][..packet.length];
        if query == b"S03-STOP" {
            stop = true;
            return false;
        }
        counts.received += 1;
        if !(12..SIZE).contains(&query.len()) || query[2] & 0x80 != 0 {
            counts.rejected += 1;
            return false;
        }
        query[2..4].copy_from_slice(&[0x80, 5]);
        true
    });

    stop
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discarded_slots_and_stop_do_not_shift_or_skip_later_replies() {
        let mut buffers = [[0u8; SIZE]; WIDTH];
        buffers[0][2] = 0x80;
        buffers[3][..8].copy_from_slice(b"S03-STOP");
        buffers[5][0] = 17;
        buffers[7][0] = 23;
        let mut ready = [(0, 12), (1, 11), (3, 8), (5, 12), (7, 4096), (8, SIZE)]
            .map(|(slot, length)| Packet {
                slot,
                length,
                peer: SockaddrIn::new(127, 0, 0, 2, 5000 + slot as u16),
                local: [127, 0, 0, 1].into(),
            })
            .to_vec();
        let mut counts = Counts::default();
        assert!(prepare(&mut ready, &mut buffers, &mut counts));
        assert_eq!((counts.received, counts.rejected), (5, 3));
        assert_eq!(ready.len(), 2);
        for (packet, slot, id) in [(&ready[0], 5, 17), (&ready[1], 7, 23)] {
            assert_eq!(packet.slot, slot);
            assert_eq!(&buffers[packet.slot][..4], &[id, 0, 0x80, 5]);
        }
    }
}
