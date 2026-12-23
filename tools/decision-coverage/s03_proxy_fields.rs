//! Check the exhausted Split state for synthetic PROXY fields, without coverage credit.

use std::net::IpAddr;

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert_eq!(args.len() % 2, 0);
    for pair in args.chunks_exact(2) {
        let body = pair[1]
            .strip_prefix("PROXY ")
            .unwrap()
            .strip_suffix("\r\n")
            .unwrap();
        let mut fields = body.split(' ');
        let consumed: Vec<_> = (0..5).map(|_| fields.next().unwrap()).collect();
        assert_eq!(consumed[0], "TCP4");
        let client: IpAddr = consumed[1].parse().unwrap();
        let destination: IpAddr = consumed[2].parse().unwrap();
        for port in &consumed[3..] {
            assert!(port.bytes().all(|byte| byte.is_ascii_digit()));
            let _: u16 = port.parse().unwrap();
        }
        let before = format!("{fields:?}");
        let tail_none = fields.next().is_none();
        let tail_unchanged = before == format!("{fields:?}");
        let second_none = fields.next().is_none();
        println!(
            "{{\"case\": {:?}, \"fields\": {:?}, \"family\": [{}, {}], \"tail_none\": {}, \"tail_unchanged\": {}, \"second_none\": {}}}",
            pair[0],
            consumed,
            client.is_ipv4(),
            destination.is_ipv4(),
            tail_none,
            tail_unchanged,
            second_none
        );
    }
}
