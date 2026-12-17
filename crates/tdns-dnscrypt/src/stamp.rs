use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use hickory_proto::{
    op::Query,
    rr::{Name, RecordType},
};
use std::{
    net::{IpAddr, SocketAddr},
    str::FromStr,
};

/// Authenticated configuration, never an assertion of local DNSSEC validation.
#[derive(Clone)]
pub struct Stamp {
    address: SocketAddr,
    provider: VerifyingKey,
    name: Name,
    properties: [u8; 8],
}
impl Stamp {
    pub fn address(&self) -> SocketAddr {
        self.address
    }
    pub fn provider_name(&self) -> String {
        self.name.to_ascii().trim_end_matches('.').into()
    }
    pub fn new(address: SocketAddr, key: [u8; 32], name: &str) -> io::Result<Self> {
        let name = name.strip_suffix('.').unwrap_or(name);
        if address.port() == 0
            || address.ip().is_unspecified()
            || address.ip().is_multicast()
            || name.len() > 253
            || !name.starts_with("2.")
            || !name.split('.').all(|s| {
                !s.is_empty()
                    && !s.starts_with('-')
                    && !s.ends_with('-')
                    && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err(invalid());
        }
        let provider = VerifyingKey::from_bytes(&key).map_err(|_| invalid())?;
        if provider.is_weak() {
            return Err(invalid());
        }
        Ok(Self {
            address,
            provider,
            name: Name::from_ascii(format!("{name}.")).map_err(|_| invalid())?,
            properties: [0; 8],
        })
    }
    pub fn encode(&self) -> String {
        let mut bytes = vec![1];
        bytes.extend(self.properties);
        for field in [
            self.address.to_string().as_bytes(),
            self.provider.as_bytes(),
            self.provider_name().as_bytes(),
        ] {
            bytes.push(field.len() as u8);
            bytes.extend(field);
        }
        format!("sdns://{}", B64.encode(bytes))
    }
    pub(super) fn question(&self) -> Query {
        Query::query(self.name.clone(), RecordType::TXT)
    }
    pub(super) fn key(&self) -> &VerifyingKey {
        &self.provider
    }
}
fn field<'a>(input: &mut &'a [u8]) -> io::Result<&'a [u8]> {
    let (&len, rest) = input.split_first().ok_or_else(invalid)?;
    let (value, next) = rest.split_at_checked(len as usize).ok_or_else(invalid)?;
    *input = next;
    Ok(value)
}
impl FromStr for Stamp {
    type Err = io::Error;
    fn from_str(s: &str) -> io::Result<Self> {
        if s.len() > 512 {
            return Err(invalid());
        }
        let raw = B64
            .decode(s.strip_prefix("sdns://").ok_or_else(invalid)?)
            .map_err(|_| invalid())?;
        if raw.len() < 9 || raw[0] != 1 {
            return Err(invalid());
        }
        let mut input = &raw[9..];
        let addr = str::from_utf8(field(&mut input)?).map_err(|_| invalid())?;
        let address = addr
            .parse::<SocketAddr>()
            .ok()
            .or_else(|| {
                let ip = addr
                    .strip_prefix('[')
                    .and_then(|a| a.strip_suffix(']'))
                    .unwrap_or(addr);
                ip.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 443))
            })
            .ok_or_else(invalid)?;
        let key = field(&mut input)?.try_into().map_err(|_| invalid())?;
        let name = str::from_utf8(field(&mut input)?).map_err(|_| invalid())?;
        if !input.is_empty() {
            return Err(invalid());
        }
        let mut stamp = Self::new(address, key, name)?;
        stamp.properties.copy_from_slice(&raw[1..9]);
        Ok(stamp)
    }
}
