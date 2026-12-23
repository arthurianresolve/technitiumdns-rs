//! Read-only DC preflight. A supported version does not validate the rest of the file.
use std::io::{self, Read};

#[derive(Debug, Eq, PartialEq)]
enum Rejection {
    Truncated,
    Magic,
    Version,
}

fn version(input: &mut &[u8]) -> Result<u8, Rejection> {
    let mut magic = [0; 2];
    input
        .read_exact(&mut magic)
        .map_err(|_| Rejection::Truncated)?;
    if &magic != b"DC" {
        return Err(Rejection::Magic);
    }
    let version = input.split_off_first().ok_or(Rejection::Truncated)?;
    if *version < 1 || *version > 7 {
        return Err(Rejection::Version);
    }
    Ok(*version)
}

fn main() -> io::Result<()> {
    for line in io::stdin().lines() {
        let line = line?;
        let (id, hex) = line.split_once('\t').expect("case and hex bytes");
        assert!(hex.is_ascii() && hex.len().is_multiple_of(2));
        let bytes: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex byte"))
            .collect();
        let mut input = bytes.as_slice();
        let outcome = version(&mut input);
        println!("{id}\t{outcome:?}\t{}", bytes.len() - input.len());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preflight_never_consumes_the_body() {
        for v in u8::MIN..=u8::MAX {
            let bytes = [b'D', b'C', v, 3, b'l', b'a', b'b'];
            let mut input = bytes.as_slice();
            let result = version(&mut input);
            assert_eq!(input, &bytes[3..]);
            assert_eq!(
                result,
                if (1..=7).contains(&v) {
                    Ok(v)
                } else {
                    Err(Rejection::Version)
                }
            );
        }
    }
}
