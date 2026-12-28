//! Linux-only loopback experiment. One pinned receiver services a bounded
//! reuseport group. Spread even a single busy flow across the queues.
use nix::sys::epoll::{Epoll, EpollCreateFlags, EpollEvent, EpollFlags};
use nix::sys::socket::{
    AddressFamily, SockFlag, SockType, SockaddrIn, bind, setsockopt, socket, sockopt,
};
use std::io;
use std::net::UdpSocket;
use std::os::fd::AsRawFd;

pub(super) const COUNT: usize = 64;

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
    // Linux classic socket filter. Select a queue independently per datagram
    // without inspecting DNS contents. The kernel copies the program on attach.
    let instruction = |code: u32, k| libc::sock_filter {
        code: code as u16,
        jt: 0,
        jf: 0,
        k,
    };
    let mut program = [
        instruction(
            libc::BPF_LD | libc::BPF_W | libc::BPF_ABS,
            (libc::SKF_AD_OFF + libc::SKF_AD_RANDOM) as u32,
        ),
        instruction(libc::BPF_ALU | libc::BPF_MOD | libc::BPF_K, COUNT as u32),
        instruction(libc::BPF_RET | libc::BPF_A, 0),
    ];
    setsockopt(
        &group[0],
        sockopt::AttachReusePortCbpf,
        &libc::sock_fprog {
            len: program.len() as u16,
            filter: program.as_mut_ptr(),
        },
    )?;
    Ok(group)
}

pub(super) struct Ready {
    poll: Epoll,
    events: [EpollEvent; COUNT],
    pending: std::ops::Range<usize>,
}

impl Ready {
    pub(super) fn new(group: &[UdpSocket]) -> io::Result<Self> {
        let poll = Epoll::new(EpollCreateFlags::EPOLL_CLOEXEC)?;
        for (index, socket) in group.iter().enumerate() {
            poll.add(socket, EpollEvent::new(EpollFlags::EPOLLIN, index as u64))?;
        }
        Ok(Self {
            poll,
            events: [EpollEvent::empty(); COUNT],
            pending: 0..0,
        })
    }

    /// Take one bounded batch from each ready socket before waiting again.
    /// Level triggering keeps queues with more than one batch visible.
    pub(super) fn take(&mut self, spin: bool) -> io::Result<Option<usize>> {
        loop {
            if let Some(index) = self.pending.next() {
                let event = self.events[index];
                if event.events() != EpollFlags::EPOLLIN {
                    return Err(io::Error::other("UDP listener epoll failed"));
                }
                return Ok(Some(event.data() as usize));
            }
            match self
                .poll
                .wait(&mut self.events, if spin { 0u16 } else { 100u16 })
            {
                Ok(0) => return Ok(None),
                Ok(count) => self.pending = 0..count,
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
        let mut ready = Ready::new(&sockets).unwrap();
        assert_eq!(ready.take(true).unwrap(), None);
        for i in [2, COUNT - 1] {
            sockets[0]
                .send_to(b"x", sockets[i].local_addr().unwrap())
                .unwrap();
        }
        // Keep the first socket readable to detect starvation of the last one.
        let mut seen = [ready.take(false).unwrap(), ready.take(false).unwrap()];
        seen.sort();
        assert_eq!(seen, [Some(2), Some(COUNT - 1)]);
        assert!(ready.take(true).unwrap().is_some());
        for i in [2, COUNT - 1] {
            sockets[i].recv(&mut [0]).unwrap();
        }
    }
}
