//! Parse file targets without resolving names or contacting an upstream.

use std::net::IpAddr;

use url::{Host, Url};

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
        let host = uri.host()?.to_owned();
        let port = uri.port().filter(|port| *port != 0);
        match uri.scheme() {
            "http" | "https" | "h3" => {
                if uri.path().is_empty() {
                    uri.set_path("/");
                }
                let port = port.unwrap_or(if uri.scheme() == "http" { 80 } else { 443 });
                (ForwardTransport::Https, host, port, Some(uri.to_string()))
            }
            "udp" => (ForwardTransport::Udp, host, port.unwrap_or(53), None),
            "tcp" => (ForwardTransport::Tcp, host, port.unwrap_or(53), None),
            "tls" => (ForwardTransport::Tls, host, port.unwrap_or(853), None),
            "quic" => (ForwardTransport::Quic, host, port.unwrap_or(853), None),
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
    if matches!(&host, Host::Domain(name) if name.is_empty() || !valid_domain(name)) {
        return None;
    }
    let is_doh = endpoint.is_some();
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
        host.to_string().to_ascii_lowercase(),
    ))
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
