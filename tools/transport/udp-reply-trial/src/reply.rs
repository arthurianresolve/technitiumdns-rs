use std::io::{self, IoSlice, IoSliceMut};
use std::os::fd::AsRawFd;

use nix::sys::socket::{
    ControlMessage, MsgFlags, MultiHeaders, SockaddrIn, recvmmsg, sendmmsg, setsockopt, sockopt,
};
use tokio::io::Interest;
use tokio::net::UdpSocket;

use super::{Counts, Mode, Packet, WIDTH};

pub(super) fn headers() -> io::Result<MultiHeaders<SockaddrIn>> {
    // nix 0.30.1's result iterator reads the receive address slots even for
    // sends. Initialize every slot once on an independent socket before timing.
    let probe = std::net::UdpSocket::bind("127.0.0.1:0")?;
    setsockopt(&probe, sockopt::Ipv4PacketInfo, &true)?;
    let mut headers = MultiHeaders::preallocate(WIDTH, Some(nix::cmsg_space!(libc::in_pktinfo)));
    let mut bytes = [[0u8; 1]; WIDTH];
    for _ in 0..WIDTH {
        probe.send_to(b"x", probe.local_addr()?)?;
    }
    let mut slices = bytes.each_mut().map(|b| [IoSliceMut::new(b)]);
    let messages = recvmmsg(
        probe.as_raw_fd(),
        &mut headers,
        &mut slices,
        MsgFlags::MSG_DONTWAIT,
        None,
    )?;
    let mut count = 0;
    for message in messages {
        if super::metadata(message, count)?.is_none() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        count += 1;
    }
    if count != WIDTH {
        return Err(io::Error::other("incomplete header initialization"));
    }
    Ok(headers)
}

fn group(packets: &mut [Packet], mode: Mode) -> usize {
    // nix shares pktinfo within a call. Keep the order within each source
    // and only submit replies from this receive, with no accumulation timer.
    let mut length = 1;
    if mode == Mode::Grouped {
        for i in 1..packets.len() {
            if packets[i].local == packets[0].local {
                packets[length..=i].rotate_right(1);
                length += 1;
            }
        }
    }
    length
}

fn progress(packets: &[Packet], lengths: impl Iterator<Item = usize>) -> io::Result<usize> {
    let mut sent = 0;
    for length in lengths {
        if packets.get(sent).map(|p| p.length) != Some(length) {
            return Err(io::Error::other("short or unexpected datagram send"));
        }
        sent += 1;
    }
    if sent == 0 {
        return Err(io::ErrorKind::WriteZero.into());
    }
    Ok(sent)
}

pub(super) async fn flush(
    socket: &UdpSocket,
    headers: &mut MultiHeaders<SockaddrIn>,
    mut ready: &mut [Packet],
    buffers: &[Vec<u8>],
    mode: Mode,
    counts: &mut Counts,
) -> io::Result<()> {
    while !ready.is_empty() {
        let length = group(ready, mode);
        let (mut packets, rest) = ready.split_at_mut(length);
        let source = libc::in_addr {
            s_addr: u32::from_ne_bytes(packets[0].local.octets()),
        };
        let info = libc::in_pktinfo {
            ipi_ifindex: 0,
            ipi_spec_dst: source,
            ipi_addr: source,
        };
        while !packets.is_empty() {
            socket.writable().await?;
            let result = socket.try_io(Interest::WRITABLE, || {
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
                progress(packets, sent.map(|message| message.bytes))
            });
            let sent = match result {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                other => other?,
            };
            counts.replied += sent as u64;
            counts.max_send = counts.max_send.max(sent);
            packets = &mut packets[sent..];
        }
        ready = rest;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(slot: usize, ip: u8) -> Packet {
        Packet {
            slot,
            length: 20 + slot,
            local: [127, 0, 0, ip].into(),
            peer: SockaddrIn::new(127, 0, 0, 2, 5000 + slot as u16),
        }
    }

    #[test]
    fn alternating_sources_keep_peers_and_payloads_together() {
        let mut packets = [
            packet(0, 1),
            packet(1, 11),
            packet(2, 1),
            packet(3, 11),
            packet(4, 1),
        ];
        assert_eq!(group(&mut packets, Mode::Single), 1);
        assert_eq!(group(&mut packets, Mode::Grouped), 3);
        assert_eq!(packets.map(|p| p.slot), [0, 2, 4, 1, 3]);
        assert_eq!(
            packets.map(|p| p.peer.port()),
            [5000, 5002, 5004, 5001, 5003]
        );
    }

    #[test]
    fn partial_send_commits_only_the_complete_prefix() {
        let packets = [packet(0, 1), packet(1, 1), packet(2, 1)];
        let sent = progress(&packets, [20, 21].into_iter()).unwrap();
        assert_eq!(packets[sent].slot, 2);
        assert_eq!(progress(&packets[sent..], [22].into_iter()).unwrap(), 1);
        for lengths in [vec![], vec![19], vec![20, 21, 22, 23]] {
            assert!(progress(&packets, lengths.into_iter()).is_err());
        }
    }
}
