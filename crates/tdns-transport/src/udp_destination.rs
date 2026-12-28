//! Destination-aware UDP replies for wildcard listeners.

use std::io;
use std::net::SocketAddr;
#[cfg(target_os = "linux")]
use std::net::{IpAddr, SocketAddrV6};

use tokio::net::UdpSocket;

/// Preserve the rejection reason for the serving loop without requiring the
/// socket adapter (also used by standalone probes) to own telemetry.
#[derive(Debug)]
pub(crate) enum ReceiveRejection {
    TruncatedPacket,
    TruncatedInfo,
    MissingDestination,
    InvalidDestination,
}

impl std::fmt::Display for ReceiveRejection {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(match self {
            Self::TruncatedPacket => "truncated UDP query",
            Self::TruncatedInfo => "truncated UDP packet information",
            Self::MissingDestination => "missing UDP destination",
            Self::InvalidDestination => "invalid UDP destination",
        })
    }
}

impl std::error::Error for ReceiveRejection {}

#[derive(Clone, Copy)]
pub(crate) struct Destination {
    bound: SocketAddr,
}

impl Destination {
    /// Capture the listener's bound address and enable packet information for
    /// wildcard listeners so replies can use the query's destination address.
    ///
    /// On platforms without packet information support, wildcard listeners
    /// return `Unsupported`; explicitly bound listeners need no ancillary data.
    pub(crate) fn new(socket: &UdpSocket) -> io::Result<Self> {
        let bound = socket.local_addr()?;
        if bound.ip().is_unspecified() {
            enable_packet_info(socket)?;
        }
        Ok(Self { bound })
    }

    /// Receive a datagram and return its peer and local destination addresses.
    ///
    /// For an explicitly bound socket, the local address is the bound address.
    /// For a wildcard socket, it is read from packet information and is suitable
    /// for selecting the source address of the matching reply.
    pub(crate) async fn receive(
        &self,
        socket: &UdpSocket,
        buffer: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, SocketAddr)> {
        if self.bound.ip().is_unspecified() {
            receive_with_destination(socket, buffer, self.bound.port()).await
        } else {
            let (length, peer) = socket.recv_from(buffer).await?;
            Ok((length, peer, self.bound))
        }
    }

    /// Send a reply to `peer`, using `local` as the source on wildcard sockets.
    ///
    /// Returns `WriteZero` if the operating system reports a short datagram
    /// send. For explicitly bound sockets the kernel uses the bound address.
    pub(crate) async fn send(
        &self,
        socket: &UdpSocket,
        reply: &[u8],
        peer: SocketAddr,
        local: SocketAddr,
    ) -> io::Result<()> {
        let sent = if self.bound.ip().is_unspecified() {
            send_from_destination(socket, reply, peer, local).await?
        } else {
            socket.send_to(reply, peer).await?
        };
        if sent != reply.len() {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "short UDP reply"));
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn enable_packet_info(socket: &UdpSocket) -> io::Result<()> {
    use nix::sys::socket::{setsockopt, sockopt};

    match socket.local_addr()?.ip() {
        IpAddr::V4(_) => setsockopt(socket, sockopt::Ipv4PacketInfo, &true)?,
        IpAddr::V6(_) => setsockopt(socket, sockopt::Ipv6RecvPacketInfo, &true)?,
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn enable_packet_info(_socket: &UdpSocket) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "wildcard UDP listeners require packet information support",
    ))
}

#[cfg(target_os = "linux")]
async fn receive_with_destination(
    socket: &UdpSocket,
    buffer: &mut [u8],
    port: u16,
) -> io::Result<(usize, SocketAddr, SocketAddr)> {
    use std::io::IoSliceMut;
    use std::os::fd::AsRawFd;

    use nix::sys::socket::{ControlMessageOwned, MsgFlags, SockaddrStorage, recvmsg};
    use tokio::io::Interest;

    loop {
        socket.readable().await?;
        let result = socket.try_io(Interest::READABLE, || {
            let mut ancillary = nix::cmsg_space!(libc::in_pktinfo, libc::in6_pktinfo);
            let mut slices = [IoSliceMut::new(buffer)];
            let message = recvmsg::<SockaddrStorage>(
                socket.as_raw_fd(),
                &mut slices,
                Some(&mut ancillary),
                MsgFlags::MSG_DONTWAIT,
            )?;
            if message.flags.contains(MsgFlags::MSG_TRUNC) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    ReceiveRejection::TruncatedPacket,
                ));
            }
            let peer = message
                .address
                .as_ref()
                .and_then(|address| {
                    address
                        .as_sockaddr_in()
                        .map(|address| SocketAddr::from(*address))
                        .or_else(|| {
                            address
                                .as_sockaddr_in6()
                                .map(|address| SocketAddr::from(*address))
                        })
                })
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing UDP peer"))?;
            let mut local = None;
            let controls = message.cmsgs().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, ReceiveRejection::TruncatedInfo)
            })?;
            for control in controls {
                match control {
                    ControlMessageOwned::Ipv4PacketInfo(info) => {
                        local = Some(SocketAddr::new(
                            IpAddr::V4(info.ipi_addr.s_addr.to_ne_bytes().into()),
                            port,
                        ));
                    }
                    ControlMessageOwned::Ipv6PacketInfo(info) => {
                        let address = std::net::Ipv6Addr::from(info.ipi6_addr.s6_addr);
                        let scope = if address.is_unicast_link_local() {
                            info.ipi6_ifindex
                        } else {
                            0
                        };
                        local = Some(SocketAddr::V6(SocketAddrV6::new(address, port, 0, scope)));
                    }
                    _ => {}
                }
            }
            let local = local.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    ReceiveRejection::MissingDestination,
                )
            })?;
            if local.ip().is_unspecified() || local.ip().is_multicast() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    ReceiveRejection::InvalidDestination,
                ));
            }
            Ok((message.bytes, peer, local))
        });
        match result {
            Ok(value) => return Ok(value),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            Err(error) => return Err(error),
        }
    }
}

#[cfg(not(target_os = "linux"))]
async fn receive_with_destination(
    _socket: &UdpSocket,
    _buffer: &mut [u8],
    _port: u16,
) -> io::Result<(usize, SocketAddr, SocketAddr)> {
    unreachable!("wildcard listener initialization rejected")
}

#[cfg(target_os = "linux")]
async fn send_from_destination(
    socket: &UdpSocket,
    reply: &[u8],
    peer: SocketAddr,
    local: SocketAddr,
) -> io::Result<usize> {
    use std::io::IoSlice;
    use std::os::fd::AsRawFd;

    use nix::sys::socket::{ControlMessage, MsgFlags, SockaddrStorage, sendmsg};
    use tokio::io::Interest;

    let address = SockaddrStorage::from(peer);
    let data = [IoSlice::new(reply)];
    loop {
        socket.writable().await?;
        let result = socket.try_io(Interest::WRITABLE, || match local {
            SocketAddr::V4(source_addr) => {
                let ip = source_addr.ip();
                let source = libc::in_addr {
                    s_addr: u32::from_ne_bytes(ip.octets()),
                };
                let info = libc::in_pktinfo {
                    ipi_ifindex: 0,
                    ipi_spec_dst: source,
                    ipi_addr: source,
                };
                sendmsg(
                    socket.as_raw_fd(),
                    &data,
                    &[ControlMessage::Ipv4PacketInfo(&info)],
                    MsgFlags::MSG_DONTWAIT,
                    Some(&address),
                )
                .map_err(Into::into)
            }
            SocketAddr::V6(source_addr) => {
                let ip = source_addr.ip();
                let info = libc::in6_pktinfo {
                    ipi6_addr: libc::in6_addr {
                        s6_addr: ip.octets(),
                    },
                    ipi6_ifindex: source_addr.scope_id(),
                };
                sendmsg(
                    socket.as_raw_fd(),
                    &data,
                    &[ControlMessage::Ipv6PacketInfo(&info)],
                    MsgFlags::MSG_DONTWAIT,
                    Some(&address),
                )
                .map_err(Into::into)
            }
        });
        match result {
            Ok(sent) => return Ok(sent),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            Err(error) => return Err(error),
        }
    }
}

#[cfg(not(target_os = "linux"))]
async fn send_from_destination(
    _socket: &UdpSocket,
    _reply: &[u8],
    _peer: SocketAddr,
    _local: SocketAddr,
) -> io::Result<usize> {
    unreachable!("wildcard listener initialization rejected")
}
