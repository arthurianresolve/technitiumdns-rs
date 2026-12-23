//! Compiler observer control; these branches earn no daemon coverage credit.

#[derive(Clone, Copy)]
enum Record {
    Subnet(u8),
    Other,
}

#[inline(never)]
fn pattern_shape(options: &[Record]) -> u32 {
    let [Record::Subnet(value)] = options else {
        return 0;
    };
    10 + u32::from(*value)
}

#[inline(never)]
fn explicit_shape(options: &[Record]) -> u32 {
    if options.len() != 1 {
        return 0;
    }
    if let Record::Subnet(value) = options[0] {
        10 + u32::from(value)
    } else {
        0
    }
}

fn main() {
    let values = match std::env::args().nth(1).as_deref() {
        Some("single-subnet") => vec![Record::Subnet(7)],
        Some("single-other") => vec![Record::Other],
        Some("two-subnets") => vec![Record::Subnet(7), Record::Subnet(7)],
        Some("two-mixed") => vec![Record::Subnet(7), Record::Other],
        Some("empty") => vec![],
        _ => std::process::exit(2),
    };
    let values = std::hint::black_box(values.as_slice());
    println!("{} {}", pattern_shape(values), explicit_shape(values));
}
