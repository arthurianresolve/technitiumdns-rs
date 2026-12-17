//! AdGuard Upstream files supply ordered fallback routes for a forwarding group.

use std::{
    borrow::Cow,
    collections::HashSet,
    io::{self, Read},
    sync::{Arc, Mutex, PoisonError, RwLock},
};

use sha2::{Digest, Sha256};

use super::{ForwardRule, ForwardTarget, MatchedRoute, select_rule};
use crate::valid_domain;

mod endpoint;

use endpoint::parse_target;

/// A file's published routes and reload handle.
///
/// Reloads are serialized per file. Readers keep using the previous immutable
/// snapshot until a complete replacement has passed validation.
#[derive(Clone)]
pub struct AdGuardUpstreams {
    shared: Arc<Shared>,
}

struct Shared {
    validate_dnssec: bool,
    byte_limit: usize,
    writer: Mutex<()>,
    active: RwLock<Option<Arc<Snapshot>>>,
}

impl AdGuardUpstreams {
    pub fn new(validate_dnssec: bool, byte_limit: usize) -> Self {
        Self {
            shared: Arc::new(Shared {
                validate_dnssec,
                byte_limit,
                writer: Mutex::new(()),
                active: RwLock::new(None),
            }),
        }
    }

    /// Parse and publish a complete file. Errors leave the current snapshot active.
    pub fn reload(&self, source: impl Read) -> io::Result<()> {
        let _writer = self
            .shared
            .writer
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut bytes = Vec::new();
        source
            .take((self.shared.byte_limit as u64).saturating_add(1))
            .read_to_end(&mut bytes)?;
        if bytes.len() > self.shared.byte_limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "AdGuard Upstream byte limit exceeded",
            ));
        }
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        if self
            .shared
            .active
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .is_some_and(|snapshot| snapshot.digest == digest)
        {
            return Ok(());
        }
        let text = decode(&bytes).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid AdGuard Upstream text encoding",
            )
        })?;
        let snapshot = Snapshot::parse(&text, self.shared.validate_dnssec, digest)?;
        let previous = self
            .shared
            .active
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .replace(Arc::new(snapshot));
        drop(previous);
        Ok(())
    }

    pub(super) fn select(&self, labels: &[&[u8]], host: Option<&str>) -> Option<MatchedRoute> {
        let snapshot = self
            .shared
            .active
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()?;
        snapshot.select(labels, host)
    }
}

fn decode(bytes: &[u8]) -> Option<Cow<'_, str>> {
    let text = match bytes {
        [0xff, 0xfe, 0, 0, data @ ..] => utf32(data, u32::from_le_bytes)?,
        [0, 0, 0xfe, 0xff, data @ ..] => utf32(data, u32::from_be_bytes)?,
        [0xff, 0xfe, data @ ..] => utf16(data, u16::from_le_bytes)?,
        [0xfe, 0xff, data @ ..] => utf16(data, u16::from_be_bytes)?,
        _ => {
            let data = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
            return str::from_utf8(data).ok().map(Cow::Borrowed);
        }
    };
    Some(Cow::Owned(text))
}

fn utf16(data: &[u8], decode_unit: fn([u8; 2]) -> u16) -> Option<String> {
    let (units, []) = data.as_chunks::<2>() else {
        return None;
    };
    char::decode_utf16(units.iter().copied().map(decode_unit))
        .collect::<Result<String, _>>()
        .ok()
}

fn utf32(data: &[u8], decode_unit: fn([u8; 4]) -> u32) -> Option<String> {
    let (units, []) = data.as_chunks::<4>() else {
        return None;
    };
    units
        .iter()
        .copied()
        .map(|unit| char::from_u32(decode_unit(unit)))
        .collect()
}

struct DomainRule {
    rule: ForwardRule,
    use_defaults: bool,
}

struct Snapshot {
    digest: [u8; 32],
    rules: Vec<DomainRule>,
    defaults: Arc<[ForwardTarget]>,
    rule_hosts: HashSet<String>,
    default_hosts: HashSet<String>,
    defaults_used_by_rule: bool,
    catch_all: Arc<str>,
}

impl Snapshot {
    fn parse(text: &str, validation: bool, digest: [u8; 32]) -> io::Result<Self> {
        let mut rules = Vec::new();
        let mut defaults = Vec::new();
        let mut rule_hosts = HashSet::new();
        let mut default_hosts = HashSet::new();
        let lines = text
            .split('\n')
            .flat_map(|line| line.strip_suffix('\r').unwrap_or(line).split('\r'));
        for (index, line) in lines.enumerate() {
            let line = line.trim_start();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let invalid = || {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid AdGuard Upstream rule on line {}", index + 1),
                )
            };
            let Some(domains) = line.strip_prefix('[') else {
                let (target, host) = parse_target(line, validation).ok_or_else(invalid)?;
                default_hosts.insert(host);
                defaults.push(target);
                continue;
            };
            let (domains, specs) = domains.rsplit_once(']').ok_or_else(invalid)?;
            let domains = domains
                .split('/')
                .map(str::trim)
                .filter(|name| !name.is_empty() && valid_domain(name))
                .map(str::to_ascii_lowercase)
                .collect();
            let use_defaults = specs == "#";
            let mut targets = Vec::new();
            if use_defaults {
                if defaults.is_empty() {
                    return Err(invalid());
                }
            } else {
                let mut words = specs.split(' ').filter(|word| !word.is_empty()).peekable();
                while let Some(endpoint) = words.next() {
                    let bootstrap = match words.next_if(|word| word.starts_with('(')) {
                        Some(value) => Some(value[1..].strip_suffix(')').ok_or_else(invalid)?),
                        None => None,
                    };
                    let (target, host) = endpoint::parse_address(endpoint, bootstrap, validation)
                        .ok_or_else(invalid)?;
                    rule_hosts.insert(host);
                    targets.push(target);
                }
                if targets.is_empty() {
                    return Err(invalid());
                }
            }
            let rule = ForwardRule::new(domains, targets).ok_or_else(invalid)?;
            rules.push(DomainRule { rule, use_defaults });
        }
        let defaults_used_by_rule = rules.iter().any(|entry| entry.use_defaults);
        Ok(Self {
            digest,
            rules,
            defaults: defaults.into(),
            rule_hosts,
            default_hosts,
            defaults_used_by_rule,
            catch_all: Arc::from("*"),
        })
    }

    fn select(&self, labels: &[&[u8]], host: Option<&str>) -> Option<MatchedRoute> {
        let is_default_host = host.is_some_and(|host| self.default_hosts.contains(host));
        if host.is_some_and(|host| self.rule_hosts.contains(host))
            || (self.defaults_used_by_rule && is_default_host)
        {
            return None;
        }
        let rules = self.rules.iter().map(|entry| {
            let targets = if entry.use_defaults {
                &self.defaults
            } else {
                &entry.rule.targets
            };
            (&entry.rule, targets)
        });
        let (rule, targets) = select_rule(rules, labels).or_else(|| {
            (!is_default_host && !self.defaults.is_empty())
                .then_some((&self.catch_all, &self.defaults))
        })?;
        Some((Arc::clone(rule), Arc::clone(targets)))
    }
}

#[cfg(all(test, feature = "dnscrypt"))]
#[test]
fn dnscrypt_stamp_import_is_atomic() {
    // RFC 8032 test vector 1, public half only.
    let key = [
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07,
        0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07,
        0x51, 0x1a,
    ];
    let stamp = tdns_dnscrypt::Stamp::new("192.0.2.1:443".parse().unwrap(), key, "2.example")
        .unwrap()
        .encode();
    let policy = AdGuardUpstreams::new(true, 1024);
    policy.reload(stamp.as_bytes()).unwrap();
    assert!(policy.reload("sdns://AQ".as_bytes()).is_err());
    let (_, targets) = policy.select(&[b"example"], None).unwrap();
    assert_eq!(
        targets[0].transport,
        crate::forwarding::ForwardTransport::DnsCrypt
    );
    assert_eq!(targets[0].endpoint, stamp);
    assert!(targets[0].validate_dnssec);
}
