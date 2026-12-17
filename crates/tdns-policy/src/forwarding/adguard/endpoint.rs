//! Parse file targets without resolving names or contacting an upstream.

use std::net::IpAddr;

use url::{Host, Position, Url};

use crate::{
    forwarding::{ForwardTarget, ForwardTransport},
    valid_domain,
};

pub(super) fn parse_target(line: &str, validation: bool) -> Option<(ForwardTarget, String)> {
    let line = line.trim();
    match line.split_once('(') {
        Some((endpoint, bootstrap)) => parse_address(
            endpoint.trim_end(),
            Some(bootstrap.strip_suffix(')')?),
            validation,
        ),
        None => parse_address(line, None, validation),
    }
}

pub(super) fn parse_address(
    address: &str,
    bootstrap: Option<&str>,
    validation: bool,
) -> Option<(ForwardTarget, String)> {
    #[cfg(feature = "dnscrypt")]
    if address.starts_with("sdns://") {
        if bootstrap.is_some() {
            return None;
        }
        let stamp = address.parse::<tdns_dnscrypt::Stamp>().ok()?;
        return Some((
            ForwardTarget {
                transport: ForwardTransport::DnsCrypt,
                endpoint: stamp.encode(),
                validate_dnssec: validation,
            },
            stamp.address().ip().to_string(),
        ));
    }
    let bootstrap = match bootstrap {
        Some(value) => {
            let (host, port) = parse_socket(value.trim())?;
            if matches!(host, Host::Domain(_)) {
                return None;
            }
            Some((host, port))
        }
        None => None,
    };
    let (transport, host, port, endpoint) = if address.contains("://") {
        let mut uri = Url::parse(address).ok()?;
        let (host, original_host) = uri_host(address, &uri)?;
        let port = uri.port();
        let dns_port = port.filter(|port| *port != 0);
        match uri.scheme() {
            "http" | "https" | "h3" => {
                if uri.path().is_empty() {
                    uri.set_path("/");
                }
                let port = port.unwrap_or(if uri.scheme() == "http" { 80 } else { 443 });
                let display_host = if original_host.is_ascii() {
                    host.to_string()
                } else {
                    original_host.to_lowercase()
                };
                let endpoint = format!(
                    "{}{display_host}{}",
                    &uri[..Position::BeforeHost],
                    &uri[Position::AfterHost..]
                );
                (ForwardTransport::Https, host, port, Some(endpoint))
            }
            "udp" => (ForwardTransport::Udp, host, dns_port.unwrap_or(53), None),
            "tcp" => (ForwardTransport::Tcp, host, dns_port.unwrap_or(53), None),
            "tls" => (ForwardTransport::Tls, host, dns_port.unwrap_or(853), None),
            "quic" => (ForwardTransport::Quic, host, dns_port.unwrap_or(853), None),
            _ => return None,
        }
    } else {
        let (host, port) = parse_socket(address)?;
        let port = port
            .or(bootstrap.as_ref().and_then(|(_, port)| *port))
            .unwrap_or(53);
        let transport = if port == 853 {
            ForwardTransport::Tls
        } else {
            ForwardTransport::Udp
        };
        (transport, host, port, None)
    };
    let is_doh = endpoint.is_some();
    let host_key = match &host {
        Host::Domain(name) => {
            // A rooted DoH authority names the same host as its DNS question.
            let name = if is_doh {
                name.strip_suffix('.').unwrap_or(name)
            } else {
                name
            };
            if name.is_empty() || !valid_domain(name) {
                return None;
            }
            name.to_ascii_lowercase()
        }
        _ => host.to_string(),
    };
    let mut endpoint = endpoint.unwrap_or_else(|| {
        if port == 53 {
            host.to_string()
        } else {
            format!("{host}:{port}")
        }
    });
    if let Some((ip, bootstrap_port)) = bootstrap {
        if bootstrap_port.is_some_and(|bootstrap_port| bootstrap_port != port)
            || (!is_doh && !matches!(host, Host::Domain(_)))
        {
            return None;
        }
        if !is_doh || host != ip {
            endpoint.push_str(&format!(" ({ip})"));
        }
    }
    Some((
        ForwardTarget {
            transport,
            endpoint,
            validate_dnssec: validation,
        },
        host_key,
    ))
}

fn uri_host<'a>(address: &'a str, uri: &Url) -> Option<(Host<String>, &'a str)> {
    let (_, address) = address.split_once("://")?;
    let authority = address.split(['/', '?', '#', '\\']).next()?;
    let host_port = authority.rsplit('@').next()?;
    if host_port.contains(['%', '*']) || host_port.bytes().any(|byte| byte.is_ascii_control()) {
        return None;
    }
    let original_host = host_port.split(':').next()?;
    let host = match uri.host()? {
        // The URL parser leaves DNS names and IPv4 literals opaque for h3 and raw DNS schemes.
        Host::Domain(_) if !matches!(uri.scheme(), "http" | "https") => {
            if let Ok(ip) = original_host.parse() {
                Host::Ipv4(ip)
            } else {
                Host::Domain(idna::domain_to_ascii(original_host).ok()?)
            }
        }
        host => host.to_owned(),
    };
    Some((host, original_host))
}

fn parse_socket(address: &str) -> Option<(Host<String>, Option<u16>)> {
    if let Ok(ip) = address.parse::<IpAddr>() {
        let host = match ip {
            IpAddr::V4(ip) => Host::Ipv4(ip),
            IpAddr::V6(ip) => Host::Ipv6(ip),
        };
        return Some((host, None));
    }
    let (host, port) = if address.starts_with('[') {
        let end = address.find(']')? + 1;
        let (host, port) = address.split_at(end);
        let port = if port.is_empty() {
            None
        } else {
            Some(port.strip_prefix(':')?.parse().ok()?)
        };
        (host, port)
    } else {
        match address.split_once(':') {
            Some((host, port)) => (host, Some(port.parse().ok()?)),
            None => (address.trim_end_matches('.'), None),
        }
    };
    Some((Host::parse(host).ok()?, port.filter(|port| *port != 0)))
}
