use std::collections::HashSet;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

use crate::ingress::{
    ClientRequest, IngressLimits, Transport, serve_connections, serve_datagrams, serve_stream,
};

const SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
const PREFIX_BYTES: usize = 16;
const V1_SIGNATURE: &[u8; 5] = b"PROXY";
const MAX_V1_LINE: usize = 107;
pub(crate) const MAX_HEADER_BYTES: usize = 256;

/// The exact kernel-observed source IPs allowed to supply a PROXY header.
#[derive(Clone)]
pub struct ProxyTrust(Arc<HashSet<IpAddr>>);

impl ProxyTrust {
    pub fn new(peers: impl IntoIterator<Item = IpAddr>) -> io::Result<Self> {
        let peers: HashSet<_> = peers.into_iter().map(|ip| ip.to_canonical()).collect();
        if peers.is_empty()
            || peers
                .iter()
                .any(|ip| ip.is_unspecified() || ip.is_multicast())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "PROXY listeners require one or more concrete trusted proxy IPs",
            ));
        }
        Ok(Self(Arc::new(peers)))
    }

    fn allows(&self, peer: SocketAddr) -> bool {
        self.0.contains(&peer.ip().to_canonical())
    }

    pub(crate) fn datagram<'a>(
        &self,
        from: SocketAddr,
        packet: &'a [u8],
    ) -> Option<(SocketAddr, &'a [u8])> {
        if !self.allows(from) {
            return None;
        }
        let (prefix, rest) = packet.split_first_chunk::<PREFIX_BYTES>()?;
        let (header, bytes) = rest.split_at_checked(header_length(prefix).ok()?)?;
        let client = source(prefix, header, 2).ok()?.unwrap_or(from);
        Some((client, bytes))
    }
}

/// UDP listener requiring an allowed immediate peer and one PROXY v2 header per datagram.
pub async fn serve_proxy_udp<F, Reply>(
    socket: UdpSocket,
    trust: ProxyTrust,
    limits: IngressLimits,
    handler: F,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()>
where
    F: Fn(ClientRequest) -> Reply + Send + Sync + 'static,
    Reply: Future<Output = Option<Vec<u8>>> + Send + 'static,
{
    serve_datagrams(socket, Some(trust), limits, handler, shutdown).await
}

/// TCP listener requiring an allowed immediate peer and one PROXY header per connection.
pub async fn serve_proxy_tcp<F, Reply>(
    listener: TcpListener,
    trust: ProxyTrust,
    limits: IngressLimits,
    handler: F,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()>
where
    F: Fn(ClientRequest) -> Reply + Send + Sync + 'static,
    Reply: Future<Output = Option<Vec<u8>>> + Send + 'static,
{
    let handler = Arc::new(handler);
    serve_connections(
        listener,
        limits,
        move |stream, proxy, listener| {
            if !trust.allows(proxy) {
                return None;
            }
            let handler = Arc::clone(&handler);
            Some(async move {
                let mut stream = BufReader::with_capacity(MAX_HEADER_BYTES, stream);
                if let Ok(Ok(client)) =
                    timeout(limits.frame_timeout, read_header(&mut stream)).await
                {
                    let _ = serve_stream(
                        stream,
                        client.unwrap_or(proxy),
                        listener,
                        Some(proxy),
                        Transport::Tcp,
                        limits,
                        &*handler,
                    )
                    .await;
                }
            })
        },
        shutdown,
    )
    .await
}

async fn read_header(stream: &mut BufReader<TcpStream>) -> io::Result<Option<SocketAddr>> {
    let mut prefix = [0; PREFIX_BYTES];
    let (version, rest) = prefix.split_at_mut(V1_SIGNATURE.len());
    stream.read_exact(version).await?;
    if version == V1_SIGNATURE {
        let mut line = Vec::new();
        (&mut *stream)
            .take((MAX_V1_LINE - V1_SIGNATURE.len()) as u64)
            .read_until(b'\n', &mut line)
            .await?;
        return parse_v1(&line);
    }
    stream.read_exact(rest).await?;
    let length = header_length(&prefix)?;
    let mut header = [0; MAX_HEADER_BYTES - PREFIX_BYTES];
    stream.read_exact(&mut header[..length]).await?;
    source(&prefix, &header[..length], 1)
}

fn parse_v1(line: &[u8]) -> io::Result<Option<SocketAddr>> {
    let body = line
        .strip_prefix(b" ")
        .and_then(|line| line.strip_suffix(b"\r\n"))
        .filter(|line| line.iter().all(|byte| matches!(byte, 0x20..=0x7e)))
        .and_then(|line| std::str::from_utf8(line).ok())
        .ok_or_else(invalid_header)?;
    let mut fields = body.split(' ');
    let family = match fields.next() {
        Some("UNKNOWN") => return Ok(None),
        Some("TCP4") => IpAddr::is_ipv4,
        Some("TCP6") => IpAddr::is_ipv6,
        _ => return Err(invalid_header()),
    };
    let [client, destination] = [parse_ip(&mut fields)?, parse_ip(&mut fields)?];
    let port = parse_port(&mut fields)?;
    parse_port(&mut fields)?;
    if !family(&client) || !family(&destination) || fields.next().is_some() {
        return Err(invalid_header());
    }
    valid_client(client, port).map(Some)
}

fn parse_ip(fields: &mut std::str::Split<'_, char>) -> io::Result<IpAddr> {
    fields
        .next()
        .and_then(|ip| ip.parse().ok())
        .ok_or_else(invalid_header)
}

fn parse_port(fields: &mut std::str::Split<'_, char>) -> io::Result<u16> {
    fields
        .next()
        .filter(|port| port.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|port| port.parse().ok())
        .ok_or_else(invalid_header)
}

fn header_length(prefix: &[u8; PREFIX_BYTES]) -> io::Result<usize> {
    let length = usize::from(u16::from_be_bytes([prefix[14], prefix[15]]));
    if !prefix.starts_with(SIGNATURE)
        || !matches!(prefix[12], 0x20 | 0x21)
        || length > MAX_HEADER_BYTES - PREFIX_BYTES
    {
        return Err(invalid_header());
    }
    Ok(length)
}

fn source(
    prefix: &[u8; PREFIX_BYTES],
    header: &[u8],
    protocol: u8,
) -> io::Result<Option<SocketAddr>> {
    if prefix[12] == 0x20 {
        return Ok(None); // LOCAL retains the kernel address and skips its opaque payload.
    }
    if prefix[13] & 0x0f != protocol {
        return Err(invalid_header());
    }
    let (client, tlvs) = match prefix[13] >> 4 {
        1 => {
            let (address, tlvs) = header
                .split_first_chunk::<12>()
                .ok_or_else(invalid_header)?;
            let ip = Ipv4Addr::new(address[0], address[1], address[2], address[3]);
            let port = u16::from_be_bytes([address[8], address[9]]);
            (SocketAddr::from((ip, port)), tlvs)
        }
        2 => {
            let (address, tlvs) = header.split_at_checked(36).ok_or_else(invalid_header)?;
            let (ip, _) = address
                .split_first_chunk::<16>()
                .ok_or_else(invalid_header)?;
            let port = u16::from_be_bytes([address[32], address[33]]);
            (SocketAddr::from((Ipv6Addr::from(*ip), port)), tlvs)
        }
        _ => return Err(invalid_header()),
    };
    validate_tlvs(tlvs)?;
    valid_client(client.ip(), client.port()).map(Some)
}

fn valid_client(ip: IpAddr, port: u16) -> io::Result<SocketAddr> {
    let ip = ip.to_canonical();
    if ip.is_unspecified() || ip.is_multicast() {
        return Err(invalid_header());
    }
    Ok(SocketAddr::new(ip, port))
}

fn validate_tlvs(mut tlvs: &[u8]) -> io::Result<()> {
    while !tlvs.is_empty() {
        let (header, rest) = tlvs.split_first_chunk::<3>().ok_or_else(invalid_header)?;
        let length = usize::from(u16::from_be_bytes([header[1], header[2]]));
        tlvs = rest.get(length..).ok_or_else(invalid_header)?;
    }
    Ok(())
}

fn invalid_header() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid PROXY header")
}
