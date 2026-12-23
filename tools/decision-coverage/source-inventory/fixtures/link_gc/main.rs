fn main() {
    let value = std::env::args().nth(1).as_deref() == Some("true");
    let result = coverage_link_probe::retained(value) + coverage_link_probe::inlined(value);
    #[cfg(retain_unused)]
    std::hint::black_box(coverage_link_probe::removed as fn(bool) -> u32);
    #[cfg(call_unused)]
    let result = result + coverage_link_probe::removed(value);
    println!("{result}");
}
