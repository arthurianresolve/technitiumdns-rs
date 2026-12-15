#![forbid(unsafe_code)]

#[path = "../../crates/tdns-legacy/src/envelope.rs"]
mod envelope;
#[path = "../../crates/tdns-wire/src/ttl.rs"]
mod ttl;

use std::num::NonZeroU32;

use envelope::{ZoneEnvelope, ZoneEnvelopeError, inspect_zone};

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let result = match args.as_slice() {
        [op, input] if op == "format" => ttl::format(input.parse().unwrap()),
        [op, input] if op == "zone" => {
            let (pairs, rest) = input.as_bytes().as_chunks::<2>();
            assert!(rest.is_empty());
            let bytes: Vec<_> = pairs
                .iter()
                .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
                .collect();
            match inspect_zone(&bytes, NonZeroU32::MIN) {
                Ok(ZoneEnvelope::V2 { .. }) => "v2".into(),
                Ok(ZoneEnvelope::V3 { .. }) => "v3".into(),
                Ok(ZoneEnvelope::V4 { .. }) => "v4".into(),
                Err(ZoneEnvelopeError::Truncated) => "truncated".into(),
                Err(ZoneEnvelopeError::Magic) => "magic".into(),
                Err(ZoneEnvelopeError::UnsupportedEnvelope(version)) => {
                    format!("envelope-{version}")
                }
                Err(ZoneEnvelopeError::UnsupportedZoneInfo(version)) => format!("info-{version}"),
                Err(ZoneEnvelopeError::InvalidRecordCount(count)) => format!("count-{count}"),
                Err(ZoneEnvelopeError::RecordBudget(count)) => format!("budget-{count}"),
            }
        }
        _ => panic!("expected format SECONDS or zone HEX"),
    };
    println!("{result}");
}
