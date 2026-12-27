//! Zone-file TTL conversion and cached reply lifetimes.

use std::fmt::{self, Write};
use std::time::Duration;

/// Advertise the remaining record lifetime as Technitium's `DnsResourceRecord.TTL`
/// does. Its `Convert.ToUInt32` rounds to the nearest second, with exact halves
/// going to the even integer. Round the remainder per record, since 59.5 becomes
/// 60 while 58.5 becomes 58 for the same elapsed half-second.
///
/// This is a wire value only. A live entry can advertise zero in its last half
/// second. Cache expiry, stale eligibility and refresh use the unrounded age.
pub fn remaining_ttl(ttl: u32, elapsed: Duration) -> u32 {
    let remaining = Duration::from_secs(u64::from(ttl)).saturating_sub(elapsed);
    let seconds = remaining.as_secs() as u32;
    match remaining.subsec_nanos().cmp(&500_000_000) {
        std::cmp::Ordering::Less => seconds,
        std::cmp::Ordering::Equal => seconds + (seconds & 1),
        std::cmp::Ordering::Greater => seconds + 1,
    }
}

const UNITS: [(u32, char); 5] = [
    (604_800, 'w'),
    (86_400, 'd'),
    (3600, 'h'),
    (60, 'm'),
    (1, 's'),
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidTtl;

impl fmt::Display for InvalidTtl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid zone-file TTL")
    }
}

impl std::error::Error for InvalidTtl {}

/// Parse the pinned en-US zone-file TTL syntax.
/// Each decimal term fits u32. Unit scaling and accumulation use wrapping u32 arithmetic.
pub fn parse(input: &str) -> Result<u32, InvalidTtl> {
    if let Some(value) = parse_decimal(input) {
        return Ok(value);
    }
    if input.is_empty() {
        return Err(InvalidTtl);
    }

    let mut total = 0u32;
    let mut term = None;
    for byte in input.bytes() {
        match byte {
            b'0'..=b'9' => term = Some(append_digit(term.unwrap_or(0), byte).ok_or(InvalidTtl)?),
            unit => {
                let multiplier = match unit.to_ascii_lowercase() {
                    b'w' => UNITS[0].0,
                    b'd' => UNITS[1].0,
                    b'h' => UNITS[2].0,
                    b'm' => UNITS[3].0,
                    b's' => UNITS[4].0,
                    _ => return Err(InvalidTtl),
                };
                let value = term.take().ok_or(InvalidTtl)?;
                total = total.wrapping_add(value.wrapping_mul(multiplier));
            }
        }
    }
    Ok(total.wrapping_add(term.unwrap_or(0)))
}

fn parse_decimal(input: &str) -> Option<u32> {
    // The pinned NumberStyles.Integer parser accepts ASCII whitespace and terminal NULs.
    let unsigned = input
        .trim_end_matches('\0')
        .trim_matches(|c| matches!(c, '\t'..='\r' | ' '));
    let (digits, negative) = match unsigned.as_bytes() {
        [b'+', tail @ ..] => (tail, false),
        [b'-', tail @ ..] => (tail, true),
        tail => (tail, false),
    };
    if digits.is_empty() {
        return None;
    }
    let mut value = 0;
    for &byte in digits {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = append_digit(value, byte)?;
    }
    (!negative || value == 0).then_some(value)
}

fn append_digit(value: u32, byte: u8) -> Option<u32> {
    value.checked_mul(10)?.checked_add(u32::from(byte - b'0'))
}

/// Format a TTL in descending units, omitting unused units except for zero seconds.
pub fn format(mut seconds: u32) -> String {
    if seconds == 0 {
        return "0s".into();
    }

    let mut result = String::new();
    for (size, suffix) in UNITS {
        if seconds >= size {
            let count = seconds / size;
            seconds %= size;
            write!(result, "{count}{suffix}").expect("formatting into String cannot fail");
        }
    }
    result
}
