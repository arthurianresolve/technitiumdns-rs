//! Linux-only loopback experiment. One pinned receiver services a bounded
//! reuseport group. The kernel selects a queue using the UDP flow identity.
use nix::poll::{PollFd, PollFlags, poll};
use nix::sys::socket::{
    AddressFamily, SockFlag, SockType, SockaddrIn, bind, setsockopt, socket, sockopt,
};
use std::io;
use std::net::UdpSocket;
use std::os::fd::{AsFd, AsRawFd};

pub(super) const COUNT: usize = 8;

pub(super) fn listeners() -> io::Result<Vec<UdpSocket>> {
    let mut group = Vec::with_capacity(COUNT);
    let mut port = 0;
    for _ in 0..COUNT {
        let fd = socket(
            AddressFamily::Inet,
            SockType::Datagram,
            SockFlag::SOCK_CLOEXEC,
            None,
        )?;
        setsockopt(&fd, sockopt::ReusePort, &true)?;
        setsockopt(&fd, sockopt::Ipv4PacketInfo, &true)?;
        super::waitone::configure_queue(&fd)?;
        bind(fd.as_raw_fd(), &SockaddrIn::new(0, 0, 0, 0, port))?;
        let listener = UdpSocket::from(fd);
        port = listener.local_addr()?.port();
        group.push(listener);
    }
    Ok(group)
}

pub(super) struct Ready<'a> {
    fds: Vec<PollFd<'a>>,
    next: usize,
    remaining: usize,
}

impl<'a> Ready<'a> {
    pub(super) fn new(group: &'a [UdpSocket]) -> Self {
        Self {
            fds: group
                .iter()
                .map(|s| PollFd::new(s.as_fd(), PollFlags::POLLIN))
                .collect(),
            next: 0,
            remaining: 0,
        }
    }

    /// Consume every ready descriptor once before polling again. Start the
    /// next scan after the last socket served, even across sparse wakeups.
    pub(super) fn take(&mut self, spin: bool) -> io::Result<Option<usize>> {
        loop {
            while self.remaining != 0 {
                let index = self.next;
                self.next = (index + 1) % self.fds.len();
                let events = self.fds[index]
                    .revents()
                    .ok_or(io::ErrorKind::InvalidData)?;
                if events.intersects(PollFlags::POLLNVAL | PollFlags::POLLERR | PollFlags::POLLHUP)
                {
                    return Err(io::Error::other("UDP listener poll failed"));
                }
                if events.contains(PollFlags::POLLIN) {
                    self.remaining -= 1;
                    return Ok(Some(index));
                }
            }
            match poll(&mut self.fds, if spin { 0u16 } else { 100u16 }) {
                Ok(0) => return Ok(None),
                // poll returns the number of ready descriptors, not their indices.
                Ok(count) => self.remaining = count as usize,
                Err(nix::errno::Errno::EINTR) => continue,
                Err(error) => return Err(error.into()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_ready_sockets_are_served_once_before_repolling() {
        let sockets: Vec<_> = (0..COUNT)
            .map(|_| UdpSocket::bind("127.0.0.1:0").unwrap())
            .collect();
        let mut ready = Ready::new(&sockets);
        assert_eq!(ready.take(true).unwrap(), None);
        for i in [2, COUNT - 1] {
            sockets[0]
                .send_to(b"x", sockets[i].local_addr().unwrap())
                .unwrap();
        }
        // Keep the first socket readable to detect starvation of the last one.
        assert_eq!(ready.take(false).unwrap(), Some(2));
        assert_eq!(ready.take(false).unwrap(), Some(COUNT - 1));
        assert_eq!(ready.take(true).unwrap(), Some(2));
        for i in [2, COUNT - 1] {
            sockets[i].recv(&mut [0]).unwrap();
        }
    }
}
