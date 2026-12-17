//! Offline DNSCrypt provider key and resolver bundle management.
use ed25519_dalek::SigningKey;
use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};
use tdns_dnscrypt::{Stamp, issue};
use zeroize::Zeroizing;

fn write(path: &str, bytes: &[u8]) -> io::Result<()> {
    let mut out = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    out.write_all(bytes)?;
    out.sync_all()
}
fn seed(path: &str) -> io::Result<Zeroizing<[u8; 32]>> {
    let mut input = File::open(Path::new(path))?;
    let mut seed = Zeroizing::new([0; 32]);
    input.read_exact(&mut *seed)?;
    if input.read(&mut [0])? != 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(seed)
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    const USAGE: &str = "tdns-dnscrypt-key init SEED | stamp SEED IP:PORT PROVIDER | issue SEED BUNDLE SERIAL START_UNIX END_UNIX";
    match args.as_slice() {
        [op, path] if op == "init" => {
            let mut bytes = Zeroizing::new([0; 32]);
            getrandom::fill(&mut *bytes)
                .map_err(|_| io::Error::other("OS randomness unavailable"))?;
            write(path, &*bytes)?;
        }
        [op, path, addr, provider] if op == "stamp" => {
            let key = SigningKey::from_bytes(&*seed(path)?);
            println!(
                "{}",
                Stamp::new(addr.parse()?, key.verifying_key().to_bytes(), provider)?.encode()
            );
        }
        [op, path, out, serial, start, end] if op == "issue" => {
            let bundle = issue(&*seed(path)?, serial.parse()?, start.parse()?, end.parse()?)?;
            write(out, &bundle)?;
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}
