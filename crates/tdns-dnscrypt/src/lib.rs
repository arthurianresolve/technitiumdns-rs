//! Classical DNSCrypt v2. DNS processing stays with the caller.
mod client;
mod server;
mod stamp;
pub use client::Client;
pub use server::{Request, ResourceMonitor, ResourceSnapshot, Server, issue};
pub use stamp::Stamp;

use crypto_secretbox::{Kdf, KeyInit, XChaCha20Poly1305, XSalsa20Poly1305, aead::Aead};
use curve25519_dalek::montgomery::MontgomeryPoint;
use curve25519_dalek::traits::IsIdentity;
use ed25519_dalek::{Signature, VerifyingKey};
use hickory_proto::op::{Message, MessageType, OpCode};
use std::{
    io,
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

const RESPONSE: &[u8; 8] = b"r6fnvWj8";
const MAX: usize = 4096;
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid DNSCrypt data")
}
fn now() -> io::Result<u32> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| invalid())?
        .as_secs()
        .try_into()
        .map_err(|_| invalid())
}
fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut b = [0; N];
    getrandom::fill(&mut b).map_err(|_| io::Error::other("OS randomness unavailable"))?;
    Ok(b)
}
fn wire(msg: &Message) -> io::Result<Vec<u8>> {
    msg.to_vec().map_err(|_| invalid())
}
fn parse(bytes: &[u8], kind: MessageType) -> io::Result<Message> {
    use hickory_proto::serialize::binary::{BinDecodable, BinDecoder};
    let mut decoder = BinDecoder::new(bytes);
    let m = Message::read(&mut decoder).map_err(|_| invalid())?;
    if !decoder.is_empty() {
        return Err(invalid());
    }
    if m.metadata.message_type != kind
        || m.metadata.op_code != OpCode::Query
        || m.queries.len() != 1
    {
        return Err(invalid());
    }
    Ok(m)
}
fn response(q: &Message, bytes: &[u8]) -> io::Result<Message> {
    let m = parse(bytes, MessageType::Response)?;
    if m.metadata.id != q.metadata.id || m.queries != q.queries {
        return Err(invalid());
    }
    Ok(m)
}
#[derive(Clone)]
struct Certificate {
    suite: u16,
    key: [u8; 32],
    magic: [u8; 8],
    serial: u32,
    start: u32,
    end: u32,
}
impl Certificate {
    fn read(raw: &[u8], provider: &VerifyingKey) -> io::Result<Self> {
        if raw.len() < 124 || &raw[..4] != b"DNSC" {
            return Err(invalid());
        }
        let suite = u16::from_be_bytes([raw[4], raw[5]]);
        if !matches!(suite, 1 | 2) {
            return Err(invalid());
        }
        let sig = Signature::from_slice(&raw[8..72]).map_err(|_| invalid())?;
        provider
            .verify_strict(&raw[72..], &sig)
            .map_err(|_| invalid())?;
        let integer = |i: usize| u32::from_be_bytes(raw[i..i + 4].try_into().unwrap());
        let cert = Self {
            suite,
            key: raw[72..104].try_into().unwrap(),
            magic: raw[104..112].try_into().unwrap(),
            serial: integer(112),
            start: integer(116),
            end: integer(120),
        };
        // Some deployed providers sign all-zero query identifiers. Accept
        // those for direct connections only. Our own listener disallows them.
        if cert.start >= cert.end || cert.magic == [255; 8] {
            return Err(invalid());
        }
        validate_key(cert.key)?;
        Ok(cert)
    }
    fn valid(&self, t: u32) -> bool {
        (self.start..=self.end).contains(&t)
    }
}
fn validate_key(key: [u8; 32]) -> io::Result<()> {
    // Require the canonical prime-order public keys generated from the X25519 base point.
    let point = MontgomeryPoint(key).to_edwards(0).ok_or_else(invalid)?;
    if key == [0; 32] || point.to_montgomery().to_bytes() != key || !point.is_torsion_free() {
        return Err(invalid());
    }
    Ok(())
}
fn public_key(secret: &[u8; 32]) -> MontgomeryPoint {
    MontgomeryPoint::mul_base_clamped(*secret)
}

enum Shared {
    ChaCha(XChaCha20Poly1305),
    Salsa(XSalsa20Poly1305),
}
impl Shared {
    fn new(suite: u16, key: [u8; 32], secret: &[u8; 32]) -> io::Result<Self> {
        validate_key(key)?;
        // DNSCrypt Box-XChaChaPoly and legacy Box-XSalsaPoly use the
        // secretbox KDF with a zero 16-byte input after X25519.
        let point = Zeroizing::new(MontgomeryPoint(key).mul_clamped(*secret));
        if point.is_identity() {
            return Err(invalid());
        }
        let input = point.as_bytes().into();
        let zero = Default::default();
        match suite {
            2 => {
                let key = Zeroizing::new(XChaCha20Poly1305::kdf(input, &zero));
                Ok(Self::ChaCha(XChaCha20Poly1305::new(&key)))
            }
            1 => {
                let key = Zeroizing::new(XSalsa20Poly1305::kdf(input, &zero));
                Ok(Self::Salsa(XSalsa20Poly1305::new(&key)))
            }
            _ => Err(invalid()),
        }
    }
    fn seal(&self, nonce: &[u8; 24], plain: &[u8], len: usize) -> io::Result<Vec<u8>> {
        if len <= plain.len() || len > MAX {
            return Err(invalid());
        }
        let mut buf = plain.to_vec();
        buf.push(128);
        buf.resize(len, 0);
        match self {
            Self::ChaCha(c) => c.encrypt(nonce.into(), buf.as_slice()),
            Self::Salsa(c) => c.encrypt(nonce.into(), buf.as_slice()),
        }
        .map_err(|_| invalid())
    }
    fn open(&self, nonce: &[u8; 24], packet: &[u8]) -> io::Result<Vec<u8>> {
        let mut buf = match self {
            Self::ChaCha(c) => c.decrypt(nonce.into(), packet),
            Self::Salsa(c) => c.decrypt(nonce.into(), packet),
        }
        .map_err(|_| invalid())?;
        let i = buf.iter().rposition(|b| *b != 0).ok_or_else(invalid)?;
        if buf[i] != 128 || i < 12 {
            return Err(invalid());
        }
        buf.truncate(i);
        Ok(buf)
    }
}

#[cfg(test)]
mod tests;
