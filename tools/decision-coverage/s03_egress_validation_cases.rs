//! Development-only single-call outbound source validation cases.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV6};

use tdns_transport::OutboundSources;

fn ipv6(address: &str, port: u16, flowinfo: u32, scope: u32) -> SocketAddrV6 {
    SocketAddrV6::new(address.parse::<Ipv6Addr>().expect("fixed IPv6 address"),
                      port, flowinfo, scope)
}

fn main() -> io::Result<()> {
    let case = std::env::args().nth(1).expect("case required");
    let (v4, v6, valid) = match case.as_str() {
        "ipv4-valid" => (Some(Ipv4Addr::new(192, 0, 2, 1)), None, true),
        "ipv4-unspecified" => (Some(Ipv4Addr::UNSPECIFIED), None, false),
        "ipv4-multicast" => (Some(Ipv4Addr::new(224, 0, 0, 1)), None, false),
        "ipv4-broadcast" => (Some(Ipv4Addr::BROADCAST), None, false),
        "ipv6-valid" => (None, Some(ipv6("2001:db8::1", 0, 0, 0)), true),
        "ipv6-unspecified" => (None, Some(ipv6("::", 0, 0, 0)), false),
        "ipv6-multicast" => (None, Some(ipv6("ff02::1", 0, 0, 0)), false),
        "ipv6-mapped" => (None, Some(ipv6("::ffff:192.0.2.1", 0, 0, 0)), false),
        "ipv6-linklocal-zero" => (None, Some(ipv6("fe80::1", 0, 0, 0)), false),
        "ipv6-linklocal-scoped" => (None, Some(ipv6("fe80::1", 0, 0, 1)), true),
        "ipv6-port" => (None, Some(ipv6("2001:db8::1", 53, 0, 0)), false),
        "ipv6-flowinfo" => (None, Some(ipv6("2001:db8::1", 0, 1, 0)), false),
        _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, "unknown case")),
    };
    let result = OutboundSources::new(v4, v6);
    if valid {
        result.expect("valid source was rejected");
        println!("{case} accepted");
    } else {
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
        println!("{case} rejected invalid source");
    }
    Ok(())
}
