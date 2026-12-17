use super::*;
use hickory_proto::{
    op::ResponseCode,
    rr::{DNSClass, RData},
};
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpSocket, UdpSocket},
    sync::Mutex,
    time::{Instant, timeout},
};

struct Session {
    cert: Certificate,
    shared: Shared,
    public: [u8; 32],
    refresh: Instant,
}
/// A single immutable route. Cache a short-lived client key per
/// certificate, never across providers, source addresses or views.
pub struct Client {
    stamp: Stamp,
    local: SocketAddr,
    budget: Duration,
    session: Mutex<Option<std::sync::Arc<Session>>>,
}
impl Client {
    pub fn new(stamp: Stamp, source: Option<IpAddr>, budget: Duration) -> io::Result<Self> {
        let v4 = stamp.address().is_ipv4();
        let ip = source.unwrap_or_else(|| {
            if v4 {
                IpAddr::from([0; 4])
            } else {
                IpAddr::from([0; 16])
            }
        });
        if ip.is_ipv4() != v4 || budget.is_zero() {
            return Err(invalid());
        }
        Ok(Self {
            stamp,
            local: SocketAddr::new(ip, 0),
            budget,
            session: Mutex::default(),
        })
    }
    async fn send(&self, payload: &[u8], tcp: bool) -> io::Result<Vec<u8>> {
        let addr = self.stamp.address();
        if tcp {
            let sock = if addr.is_ipv4() {
                TcpSocket::new_v4()?
            } else {
                TcpSocket::new_v6()?
            };
            sock.bind(self.local)?;
            let mut stream = sock.connect(addr).await?;
            stream
                .write_u16(payload.len().try_into().map_err(|_| invalid())?)
                .await?;
            stream.write_all(payload).await?;
            let len = usize::from(stream.read_u16().await?);
            if !(12..=MAX).contains(&len) {
                return Err(invalid());
            }
            let mut buf = vec![0; len];
            stream.read_exact(&mut buf).await?;
            Ok(buf)
        } else {
            let sock = UdpSocket::bind(self.local).await?;
            sock.connect(addr).await?;
            sock.send(payload).await?;
            let mut buf = vec![0; MAX + 1];
            let n = sock.recv(&mut buf).await?;
            if n > MAX {
                return Err(invalid());
            }
            buf.truncate(n);
            Ok(buf)
        }
    }
    async fn discover(&self, tcp: bool) -> io::Result<Certificate> {
        let mut q = Message::new(
            u16::from_be_bytes(random()?),
            MessageType::Query,
            OpCode::Query,
        );
        q.add_query(self.stamp.question());
        q.metadata.recursion_desired = true;
        let reply = response(&q, &self.send(&wire(&q)?, tcp).await?)?;
        if reply.metadata.truncation || reply.metadata.response_code != ResponseCode::NoError {
            return Err(invalid());
        }
        let time = now()?;
        reply
            .answers
            .into_iter()
            .filter(|r| r.name == q.queries[0].name && r.dns_class == DNSClass::IN)
            .filter_map(|r| {
                let RData::TXT(txt) = r.data else { return None };
                Certificate::read(&txt.txt_data.concat(), self.stamp.key()).ok()
            })
            .filter(|c| c.valid(time))
            .max_by_key(|c| (c.suite, c.serial))
            .ok_or_else(invalid)
    }
    async fn session(&self) -> io::Result<std::sync::Arc<Session>> {
        let mut guard = self.session.lock().await;
        let time = now()?;
        if let Some(s) = guard.as_ref()
            && s.cert.valid(time)
            && Instant::now() < s.refresh
        {
            return Ok(s.clone());
        }
        let found = match timeout(self.budget / 4, self.discover(false)).await {
            Ok(Ok(c)) => Ok(c),
            _ => self.discover(true).await,
        };
        let time = now()?;
        if let Some(old) = guard.as_ref()
            && old.cert.valid(time)
            && found.as_ref().map_or(true, |c| {
                (c.suite, c.serial) < (old.cert.suite, old.cert.serial)
            })
        {
            return Ok(old.clone());
        }
        let cert = found?;
        let secret = Zeroizing::new(random()?);
        let shared = Shared::new(cert.suite, cert.key, &secret)?;
        let refresh = Instant::now()
            + Duration::from_secs(u64::from(cert.end.saturating_sub(time) / 2).clamp(1, 3600));
        let s = std::sync::Arc::new(Session {
            cert,
            shared,
            public: *public_key(&secret).as_bytes(),
            refresh,
        });
        *guard = Some(s.clone());
        Ok(s)
    }
    async fn exchange(&self, q: &Message) -> io::Result<Vec<u8>> {
        let plain = wire(q)?;
        if plain.len() + 69 > MAX
            || q.queries.len() != 1
            || q.metadata.message_type != MessageType::Query
        {
            return Err(invalid());
        }
        let s = self.session().await?;
        for tcp in [false, true] {
            if !tcp && plain.len() + 69 > 1232 {
                continue;
            }
            if !s.cert.valid(now()?) {
                return Err(invalid());
            }
            let mut nonce = [0; 24];
            nonce[..12].copy_from_slice(&random::<12>()?);
            let mut payload = s.cert.magic.to_vec();
            payload.extend(s.public);
            payload.extend(&nonce[..12]);
            let len = if tcp {
                (plain.len() + 1 + usize::from(random::<1>()?[0])).min(MAX - 68)
            } else {
                (plain.len() + 1).next_multiple_of(64).clamp(512, 1164)
            };
            payload.extend(s.shared.seal(&nonce, &plain, len)?);
            let buf = if tcp {
                self.send(&payload, true).await?
            } else {
                match timeout(self.budget / 3, self.send(&payload, false)).await {
                    Ok(Ok(b)) => b,
                    _ => continue,
                }
            };
            check_header(&buf, &nonce)?;
            nonce.copy_from_slice(&buf[8..32]);
            let bytes = s.shared.open(&nonce, &buf[32..])?;
            if complete(q, &bytes)? {
                return Ok(bytes);
            }
        }
        Err(invalid())
    }
    pub async fn query(&self, q: &Message) -> io::Result<Vec<u8>> {
        timeout(self.budget, self.exchange(q))
            .await
            .map_err(|_| io::ErrorKind::TimedOut)?
    }
}

pub(super) fn check_header(buf: &[u8], nonce: &[u8; 24]) -> io::Result<()> {
    if !(61..MAX).contains(&buf.len())
        || !buf.starts_with(RESPONSE)
        || buf[8..20] != nonce[..12]
        || buf[20..32] == [0; 12]
    {
        return Err(invalid());
    }
    Ok(())
}

pub(super) fn complete(q: &Message, bytes: &[u8]) -> io::Result<bool> {
    Ok(!response(q, bytes)?.metadata.truncation)
}
