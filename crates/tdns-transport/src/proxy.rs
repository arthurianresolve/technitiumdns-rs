use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;

use ipnet::{IpNet, Ipv4Net};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

use crate::ingress::{
    ClientRequest, IngressLimits, StreamContext, Transport, serve_connections, serve_datagrams,
    serve_stream,
};

const SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
const PREFIX_BYTES: usize = 16;
const V1_SIGNATURE: &[u8; 5] = b"PROXY";
const MAX_V1_LINE: usize = 107;
pub(crate) const MAX_HEADER_BYTES: usize = 256;

/// One source network in the ordered PROXY trust policy.
#[derive(Clone, Copy)]
pub struct ProxyRule {
    network: IpNet,
    allow: bool,
}

impl FromStr for ProxyRule {
    type Err = io::Error;

    fn from_str(rule: &str) -> io::Result<Self> {
        let rule = rule.trim();
        let (network, allow) = rule
            .strip_prefix('!')
            .map_or((rule, true), |network| (network, false));
        let network = if let Ok(addr) = network.parse::<IpAddr>() {
            Self::for_host(addr)?.network
        } else {
            let network = network
                .parse::<IpNet>()
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
            if let IpNet::V6(v6) = network
                && let Some(prefix) = v6.prefix_len().checked_sub(96)
                && let Some(mapped) = v6.addr().to_ipv4_mapped()
            {
                IpNet::V4(Ipv4Net::new(mapped, prefix).map_err(io::Error::other)?).trunc()
            } else {
                network.trunc()
            }
        };
        Ok(Self { network, allow })
    }
}

impl ProxyRule {
    fn for_host(addr: IpAddr) -> io::Result<Self> {
        let ip = addr.to_canonical();
        if ip.is_unspecified() || ip.is_multicast() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid trusted proxy address",
            ));
        }
        Ok(Self {
            network: IpNet::from(ip),
            allow: true,
        })
    }
}

/// First matching rule for the kernel-observed source IP wins. Unmatched peers are denied.
#[derive(Clone)]
pub struct ProxyTrust(Arc<[ProxyRule]>);

impl ProxyTrust {
    pub fn new(peers: impl IntoIterator<Item = IpAddr>) -> io::Result<Self> {
        let rules = peers
            .into_iter()
            .map(ProxyRule::for_host)
            .collect::<io::Result<Vec<_>>>()?;
        Self::from_rules(rules)
    }

    pub fn from_rules(rules: Vec<ProxyRule>) -> io::Result<Self> {
        if !(1..=usize::from(u8::MAX)).contains(&rules.len()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "PROXY listeners require between 1 and 255 trust rules",
            ));
        }
        Ok(Self(rules.into()))
    }

    fn allows(&self, peer: SocketAddr) -> bool {
        let ip = peer.ip().to_canonical();
        self.0
            .iter()
            .find(|rule| rule.network.contains(&ip))
            .is_some_and(|rule| rule.allow)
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
    serve_datagrams(socket, Some(trust), limits, None, handler, shutdown).await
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
        Transport::Tcp,
        move |stream, proxy, listener| {
            if !trust.allows(proxy) {
                crate::counters::record(Transport::Tcp, crate::TransportEvent::ProxyRejected);
                return None;
            }
            let handler = Arc::clone(&handler);
            Some(async move {
                let mut stream = BufReader::with_capacity(MAX_HEADER_BYTES, stream);
                let client = match timeout(limits.frame_timeout, read_header(&mut stream)).await {
                    Ok(Ok(client)) => client,
                    Ok(Err(_)) => {
                        crate::counters::record(
                            Transport::Tcp,
                            crate::TransportEvent::ProxyRejected,
                        );
                        return;
                    }
                    Err(_) => {
                        crate::counters::record(
                            Transport::Tcp,
                            crate::TransportEvent::FrameTimeout,
                        );
                        return;
                    }
                };
                let _ = serve_stream(
                    stream,
                    StreamContext::new(
                        client.unwrap_or(proxy),
                        listener,
                        Some(proxy),
                        Transport::Tcp,
                    ),
                    limits,
                    &*handler,
                )
                .await;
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

#[cfg(test)]
mod tests {
    use super::{ProxyRule, ProxyTrust};

    #[test]
    fn network_rules_are_ordered_and_deny_unmatched_peers() {
        let permit: ProxyRule = "127.0.0.0/24".parse().unwrap();
        let deny: ProxyRule = "!127.0.0.2".parse().unwrap();
        let peer = "127.0.0.2:53".parse().unwrap();
        let policy = ProxyTrust::from_rules(vec![deny, permit]).unwrap();
        assert!(!policy.allows(peer));
        assert!(policy.allows("127.0.0.3:53".parse().unwrap()));
        assert!(!policy.allows("127.0.1.3:53".parse().unwrap()));
        assert!(
            ProxyTrust::from_rules(vec![permit, deny])
                .unwrap()
                .allows(peer)
        );
    }

    #[test]
    fn rules_match_ipv6_and_canonical_ipv4_mapped_peers() {
        let rules = [
            "::ffff:192.0.2.0/120".parse().unwrap(),
            "2001:db8:31::/64".parse().unwrap(),
        ];
        let policy = ProxyTrust::from_rules(rules.to_vec()).unwrap();
        assert!(policy.allows("192.0.2.18:53".parse().unwrap()));
        assert!(policy.allows("[::ffff:192.0.2.18]:53".parse().unwrap()));
        assert!(policy.allows("[2001:db8:31::20]:53".parse().unwrap()));
        assert!(!policy.allows("[2001:db8:32::20]:53".parse().unwrap()));
        assert!(ProxyTrust::from_rules(vec![]).is_err());
        assert!(ProxyTrust::from_rules(vec![rules[0]; 256]).is_err());
        assert!("192.0.2.0/33".parse::<ProxyRule>().is_err());
    }
}
