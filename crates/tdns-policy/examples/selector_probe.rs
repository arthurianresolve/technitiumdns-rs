use std::{hint::black_box, net::Ipv4Addr, time::Instant};
use tdns_config::forwarding::ForwardingConfig;
use tdns_policy::forwarding::ForwardingPolicy;

fn main() {
    let count: usize = std::env::args().nth(1).unwrap().parse().unwrap();
    let domains: Vec<_> = (0..count)
        .map(|i| format!(r#""r{i:04}.bench.test""#))
        .collect();
    let document = r#"{"enableForwarding":true,"networkGroupMap":{"127.0.0.0/8":"main"},"forwarders":[{"name":"peer","forwarderAddresses":["192.0.2.1"]}],"groups":[{"name":"main","forwardings":[{"domains":[RULES],"forwarders":["peer"]}]}]}"#.replace("RULES",&domains.join(","));
    let config = ForwardingConfig::read(document.as_bytes()).unwrap();
    let (policy, skipped) = ForwardingPolicy::from_config(config, |_| unreachable!()).unwrap();
    assert!(skipped.is_empty());
    let last = format!("r{:04}", count - 1);
    let matched = format!("{last}.bench.test");
    let names: [[&[u8]; 3]; 2] = [
        [last.as_bytes(), b"bench", b"test"],
        [b"absent", b"bench", b"test"],
    ];
    let select = |i: usize| {
        policy.select(Ipv4Addr::LOCALHOST.into(), black_box(&names[i % 2]), || {
            false
        })
    };
    assert_eq!(select(0).unwrap().rule.as_ref(), matched);
    assert!(select(1).is_none());
    for i in 0..2048 {
        black_box(select(i));
    }
    let start = Instant::now();
    for i in 0..8192 {
        black_box(select(i));
    }
    println!("{count}\t{:.1}", start.elapsed().as_nanos() as f64 / 8192.);
}
