use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use std::process::ExitCode;

const MAX_RESULT_BYTES: usize = 64 * 1024;

fn main() -> ExitCode {
    let Some(path) = std::env::args_os()
        .nth(1)
        .filter(|_| std::env::args_os().len() == 2)
    else {
        eprintln!("Usage: tdns-testkit OBSERVED-TTL.jsonl");
        return ExitCode::from(2);
    };
    match compare(Path::new(&path)) {
        Ok(matches) => {
            println!("{matches} exact TTL matches");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("tdns-testkit: {error}");
            ExitCode::FAILURE
        }
    }
}

fn compare(path: &Path) -> Result<usize, Box<dyn std::error::Error>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_RESULT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_RESULT_BYTES {
        return Err(
            io::Error::new(io::ErrorKind::InvalidData, "TTL evidence exceeds 64 KiB").into(),
        );
    }
    Ok(tdns_testkit::reviewed_ttl_baseline()?.compare(&bytes)?)
}
