//! Optional, single-threaded S02-DECODE allocation check. No network access.
//! Build the fixture, run one warm-up, then count only decode and drop.
use std::hint::black_box;

use allocation_counter::{AllocationInfo, measure};
use tdns_wire::datagram::{Datagram, WireError};

const MAX_CALLS: u64 = 65_536;
const MAX_REQUESTED: u64 = 32 * 1024 * 1024;
const MAX_LIVE: u64 = 16 * 1024 * 1024;
const REPEATS: usize = 8;
const NAME: &[u8] = b"\x03lab\x07example\x03com\0";

fn frame(size: usize, compressed: bool, empty: bool) -> Vec<u8> {
    let owner = if compressed { &[0xc0, 12][..] } else { NAME };
    let mut bytes = vec![0, 1, 0x84, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    bytes.extend_from_slice(NAME);
    bytes.extend_from_slice(&[0, 1, 0, 1]);

    let append = |out: &mut Vec<u8>, kind: u16, data: &[u8]| {
        out.extend_from_slice(owner);
        out.extend_from_slice(&kind.to_be_bytes());
        out.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
        out.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
        out.extend_from_slice(data);
    };
    append(&mut bytes, 65000, if empty { &[] } else { &[1] });
    let count = (size - bytes.len() - owner.len() - 11) / (owner.len() + 14);
    for n in 0..count {
        let [a, b] = u16::try_from(n).unwrap().to_be_bytes();
        append(&mut bytes, 1, &[10, 0, a, b]);
    }
    // Leave one final nonempty record so that the shortened control always
    // stops inside RDATA. Its header must still fit the preflight minimum.
    let len = size - bytes.len() - owner.len() - 10;
    append(&mut bytes, 65003, &vec![0; len]);
    bytes[6..8].copy_from_slice(&u16::try_from(count + 2).unwrap().to_be_bytes());
    assert_eq!(bytes.len(), size);
    bytes
}

fn within_budget(info: &AllocationInfo) -> bool {
    info.count_total <= MAX_CALLS
        && info.bytes_total <= MAX_REQUESTED
        && info.bytes_max <= MAX_LIVE
        && info.count_current == 0
        && info.bytes_current == 0
}

fn sample(input: &[u8], error: Option<WireError>) -> AllocationInfo {
    let decode = || {
        let result = black_box(Datagram::decode(black_box(input)));
        assert_eq!(result.as_ref().err().copied(), error);
        drop(result);
    };
    decode();
    let info = measure(decode);
    assert!(within_budget(&info), "{info:?}");
    if error == Some(WireError::Oversized) {
        assert_eq!(info.count_total, 0);
    } else {
        assert!(info.count_total > 0 && info.bytes_max > 0);
    }
    for _ in 1..REPEATS {
        assert_eq!(info, measure(decode));
    }
    info
}

fn main() {
    // Positive control for the observer, with the allocation still live.
    let mut held = None;
    let control = measure(|| held = Some(black_box(Box::new(1_u64))));
    assert_eq!((control.count_current, control.bytes_current), (1, 8));
    assert!(!within_budget(&control));
    drop(held);

    println!("size,compressed,empty,case,calls,requested,peak_live,retained");
    for size in [4096, 65535] {
        for compressed in [false, true] {
            for empty in [false, true] {
                let packet = frame(size, compressed, empty);
                for (case, input, error) in [
                    ("valid", packet.as_slice(), None),
                    (
                        "truncated",
                        &packet[..size - 1],
                        Some(WireError::InvalidMessage),
                    ),
                ] {
                    let info = sample(input, error);
                    println!(
                        "{size},{compressed},{empty},{case},{},{},{},{}",
                        info.count_total, info.bytes_total, info.bytes_max, info.bytes_current
                    );
                }
            }
        }
    }
    sample(&vec![0; 65536], Some(WireError::Oversized));
}
