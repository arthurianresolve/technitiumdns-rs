#![forbid(unsafe_code)]

fn negation(a: bool, b: bool) -> bool {
    if !a && b {
        return true;
    }
    false
}

fn singleton(a: bool) -> bool {
    if a {
        return true;
    }
    false
}

fn repeated(a: bool, b: bool) -> bool {
    if (a && b) || a {
        return true;
    }
    false
}

fn nested(a: bool, b: bool, c: bool) -> bool {
    if a && (b || c) {
        return true;
    }
    false
}

fn returned(a: bool, b: bool) -> bool {
    a && b
}

fn pattern(a: bool, b: bool, c: bool) -> bool {
    matches!((a, b, c), (true, _, false) | (false, true, true))
}

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [decision, a, b, c] = args.as_slice() else {
        std::process::exit(2);
    };
    let (a, b, c) = (a == "1", b == "1", c == "1");
    let result = match decision.as_str() {
        "negation" => negation(a, b),
        "singleton" => singleton(a),
        "repeated" => repeated(a, b),
        "nested" => nested(a, b, c),
        "returned" => returned(a, b),
        "pattern" => pattern(a, b, c),
        _ => std::process::exit(2),
    };
    println!("{}", u8::from(result));
}
