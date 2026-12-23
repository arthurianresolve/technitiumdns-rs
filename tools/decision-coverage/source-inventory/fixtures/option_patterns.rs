//! Compiler-observer control. These executions earn no daemon coverage credit.

#[inline(never)]
fn let_value(input: Option<u32>) -> u32 {
    let Some(value) = std::hint::black_box(input) else {
        return 11;
    };
    value.wrapping_add(3)
}

#[inline(never)]
fn if_value(input: Option<u32>) -> u32 {
    if let Some(value) = std::hint::black_box(input) {
        value.wrapping_add(7)
    } else {
        17
    }
}

#[inline(never)]
fn let_reference(input: Option<&u32>) -> u32 {
    let Some(value) = std::hint::black_box(input) else {
        return 23;
    };
    value.wrapping_add(13)
}

#[inline(never)]
fn if_reference(input: Option<&u32>) -> u32 {
    if let Some(value) = std::hint::black_box(input) {
        value.wrapping_add(19)
    } else {
        29
    }
}

fn main() {
    let case = std::env::args().nth(1).expect("one control case");
    let values: &[Option<u32>] = match case.as_str() {
        "some" => &[Some(3)],
        "none" => &[None],
        "many-some" => &[Some(3), Some(3), Some(3)],
        "many-none" => &[None, None, None],
        "mixed" => &[Some(3), None, Some(3)],
        _ => panic!("unknown control case"),
    };
    let result: u32 = values
        .iter()
        .map(|&value| {
            let_value(value)
                + if_value(value)
                + let_reference(value.as_ref())
                + if_reference(value.as_ref())
        })
        .sum();
    println!("{result}");
}
