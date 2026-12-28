//! Import the legacy Advanced Forwarding app's JSON into a validated configuration.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::{self, Read};
use std::net::IpAddr;
use std::path::PathBuf;

use crate::connection_pool::ConnectionPoolSettings;
use ipnet::IpNet;
use serde::{Deserialize, Deserializer, de};
use serde_json::value::RawValue;

/// Maximum serialized size accepted for a forwarding configuration.
///
/// The daemon uses this limit before buffering a replacement during reload.
pub const MAX_CONFIG_BYTES: u64 = 128 * 1024;
const MAX_EXPANDED_TARGET_BYTES: usize = 4 * 1024 * 1024;

pub struct ForwardingConfig {
    pub app_preference: u8,
    pub enabled: bool,
    /// A dangling group retains its prefix and suppresses shorter matches.
    pub networks: Vec<(IpNet, Option<usize>)>,
    pub forwarders: Vec<NamedForwarder>,
    pub groups: Vec<Group>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Protocol {
    #[default]
    Udp,
    Tcp,
    Tls,
    Https,
    Quic,
}

pub struct NamedForwarder {
    pub protocol: Protocol,
    pub addresses: Vec<String>,
    pub validate_dnssec: bool,
    pub connection_pool: Option<ConnectionPoolSettings>,
}

pub struct Group {
    pub name: String,
    pub enabled: bool,
    pub rules: Vec<Rule>,
    pub files: Vec<UpstreamFile>,
}

pub struct Rule {
    pub domains: Vec<String>,
    pub forwarders: Vec<usize>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpstreamFile {
    #[serde(rename = "configFile")]
    pub path: PathBuf,
    #[serde(rename = "dnssecValidation", default = "enabled")]
    pub validate_dnssec: bool,
    #[serde(default)]
    proxy: Option<String>,
}

#[derive(Debug)]
pub enum ImportError {
    Read(io::Error),
    Json {
        line: usize,
        column: usize,
    },
    MissingRuleField {
        field: &'static str,
        group: usize,
        rule: usize,
    },
    InvalidRuleField {
        field: &'static str,
        group: usize,
        rule: usize,
    },
    UnknownForwarder {
        group: usize,
        rule: usize,
    },
    InvalidConfig(&'static str),
}

impl fmt::Display for ImportError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(error) => write!(out, "could not read forwarding configuration: {error}"),
            Self::Json { line, column } => {
                write!(
                    out,
                    "invalid forwarding JSON at line {line} column {column}"
                )
            }
            Self::MissingRuleField { field, group, rule } => {
                write!(
                    out,
                    "missing {field} in forwarding group {group} rule {rule}"
                )
            }
            Self::InvalidRuleField { field, group, rule } => {
                write!(
                    out,
                    "invalid {field} in forwarding group {group} rule {rule}"
                )
            }
            Self::UnknownForwarder { group, rule } => {
                write!(
                    out,
                    "unknown forwarder in forwarding group {group} rule {rule}"
                )
            }
            Self::InvalidConfig(reason) => out.write_str(reason),
        }
    }
}

impl std::error::Error for ImportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Read(error) => Some(error),
            _ => None,
        }
    }
}

type Result<T> = std::result::Result<T, ImportError>;

impl ForwardingConfig {
    pub fn read(reader: impl Read) -> Result<Self> {
        let mut bytes = Vec::new();
        reader
            .take(MAX_CONFIG_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(ImportError::Read)?;
        if bytes.len() as u64 > MAX_CONFIG_BYTES {
            return Err(ImportError::InvalidConfig(
                "forwarding configuration exceeds 128 KiB",
            ));
        }
        let raw: RawConfig = serde_json::from_slice(&bytes).map_err(|error| ImportError::Json {
            line: error.line(),
            column: error.column(),
        })?;
        raw.validate()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawConfig {
    #[serde(default = "default_app_preference")]
    app_preference: u8,
    #[serde(default = "enabled")]
    enable_forwarding: bool,
    #[serde(deserialize_with = "network_entries")]
    network_group_map: Vec<(String, String)>,
    forwarders: Option<Vec<RawForwarder>>,
    groups: Vec<RawGroup>,
}

fn enabled() -> bool {
    true
}

fn default_app_preference() -> u8 {
    200
}

fn network_entries<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Vec<(String, String)>, D::Error> {
    struct Entries;

    impl<'de> de::Visitor<'de> for Entries {
        type Value = Vec<(String, String)>;

        fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
            out.write_str("a map of networks to group names")
        }

        fn visit_map<M: de::MapAccess<'de>>(
            self,
            mut map: M,
        ) -> std::result::Result<Self::Value, M::Error> {
            let mut entries = Vec::new();
            while let Some(entry) = map.next_entry()? {
                entries.push(entry);
            }
            Ok(entries)
        }
    }

    deserializer.deserialize_map(Entries)
}

impl RawConfig {
    fn validate(self) -> Result<ForwardingConfig> {
        let mut forwarders = Vec::new();
        let mut by_forwarder = HashMap::new();
        for raw in self.forwarders.unwrap_or_default() {
            if raw.forwarder_addresses.iter().any(String::is_empty) {
                return Err(ImportError::InvalidConfig("empty forwarding endpoint"));
            }
            let protocol = raw
                .forwarder_protocol
                .as_deref()
                .map(legacy_text)
                .transpose()?
                .as_deref()
                .map(parse_protocol)
                .transpose()?
                .unwrap_or_default();
            if raw.connection_pool.is_some()
                && !matches!(protocol, Protocol::Tls | Protocol::Https | Protocol::Quic)
            {
                return Err(ImportError::InvalidConfig(
                    "connectionPool requires a TLS, HTTPS or QUIC forwarder",
                ));
            }
            let entry = ForwarderRef {
                index: forwarders.len(),
                proxy: raw.proxy,
                cost: raw
                    .forwarder_addresses
                    .iter()
                    // Expansion owns protocol, endpoint and validation fields;
                    // pool policy stays with the named upstream.
                    .map(|address| size_of::<(Protocol, String, bool)>() + address.len())
                    .sum(),
            };
            if by_forwarder.insert(raw.name, entry).is_some() {
                return Err(ImportError::InvalidConfig("duplicate named forwarder"));
            }
            forwarders.push(NamedForwarder {
                protocol,
                addresses: raw.forwarder_addresses,
                validate_dnssec: raw.dnssec_validation,
                connection_pool: raw.connection_pool,
            });
        }
        let mut budget = MAX_EXPANDED_TARGET_BYTES;
        let mut groups = Vec::new();
        let mut by_group = HashMap::new();
        for raw in self.groups {
            let group = groups.len();
            if by_group.insert(raw.name.clone(), group).is_some() {
                return Err(ImportError::InvalidConfig("duplicate forwarding group"));
            }
            groups.push(raw.resolve(group, &by_forwarder, &mut budget)?);
        }
        let mut seen = HashSet::new();
        let mut networks = Vec::new();
        for (text, group) in self.network_group_map {
            let net = parse_network(&text)?;
            if !seen.insert(net) {
                return Err(ImportError::InvalidConfig("duplicate forwarding network"));
            }
            networks.push((net, by_group.get(&group).copied()));
        }
        Ok(ForwardingConfig {
            app_preference: self.app_preference,
            enabled: self.enable_forwarding,
            networks,
            groups,
            forwarders,
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawForwarder {
    name: String,
    #[serde(default, deserialize_with = "present_token")]
    forwarder_protocol: Option<Box<RawValue>>,
    forwarder_addresses: Vec<String>,
    #[serde(default = "enabled")]
    dnssec_validation: bool,
    proxy: Option<String>,
    #[serde(alias = "connection_pool")]
    connection_pool: Option<ConnectionPoolSettings>,
}

struct ForwarderRef {
    index: usize,
    proxy: Option<String>,
    cost: usize,
}

fn parse_protocol(value: &str) -> Result<Protocol> {
    match value.trim().to_ascii_lowercase().as_str() {
        "udp" | "0" => Ok(Protocol::Udp),
        "tcp" | "1" => Ok(Protocol::Tcp),
        "tls" | "2" => Ok(Protocol::Tls),
        "https" | "3" => Ok(Protocol::Https),
        "quic" | "5" => Ok(Protocol::Quic),
        _ => Err(ImportError::InvalidConfig(
            "unsupported forwarding protocol",
        )),
    }
}

fn check_proxy(proxy: &Option<String>) -> Result<()> {
    if proxy.as_deref().is_some_and(|name| !name.is_empty()) {
        return Err(ImportError::InvalidConfig(
            "proxy-backed forwarders are not supported",
        ));
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawGroup {
    name: String,
    #[serde(default = "enabled")]
    enable_forwarding: bool,
    forwardings: Option<Vec<RawRule>>,
    adguard_upstreams: Option<Vec<UpstreamFile>>,
}

impl RawGroup {
    fn resolve(
        self,
        group: usize,
        forwarders: &HashMap<String, ForwarderRef>,
        budget: &mut usize,
    ) -> Result<Group> {
        let rules = self
            .forwardings
            .unwrap_or_default()
            .into_iter()
            .enumerate()
            .map(|(rule, entry)| entry.resolve(group, rule, forwarders, budget))
            .collect::<Result<_>>()?;
        let files = self.adguard_upstreams.unwrap_or_default();
        let mut paths = HashSet::new();
        for file in &files {
            check_proxy(&file.proxy)?;
            if file.path.as_os_str().is_empty() || !paths.insert(file.path.as_os_str()) {
                return Err(ImportError::InvalidConfig(
                    "empty or duplicate AdGuard upstream path",
                ));
            }
        }
        Ok(Group {
            name: self.name,
            enabled: self.enable_forwarding,
            rules,
            files,
        })
    }
}

#[derive(Deserialize)]
struct RawRule {
    #[serde(default, deserialize_with = "present_token")]
    domains: Option<Box<RawValue>>,
    #[serde(default, deserialize_with = "present_token")]
    forwarders: Option<Box<RawValue>>,
}

fn present_token<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<Box<RawValue>>, D::Error> {
    Box::<RawValue>::deserialize(deserializer).map(Some)
}

impl RawRule {
    fn resolve(
        self,
        group: usize,
        rule: usize,
        forwarders: &HashMap<String, ForwarderRef>,
        budget: &mut usize,
    ) -> Result<Rule> {
        let read_array = |value, field| read_rule_array(value, field, group, rule);
        let names = read_array(self.forwarders.as_deref(), "forwarders")?;
        let mut references = Vec::with_capacity(names.len());
        for name in names {
            let entry = forwarders
                .get(&legacy_text(name)?)
                .ok_or(ImportError::UnknownForwarder { group, rule })?;
            check_proxy(&entry.proxy)?;
            *budget = budget
                .checked_sub(entry.cost)
                .ok_or(ImportError::InvalidConfig(
                    "expanded forwarding targets exceed 4 MiB",
                ))?;
            references.push(entry.index);
        }
        let domains = match self.domains.as_deref() {
            Some(value) if value.get() == "null" => Vec::new(),
            value => read_array(value, "domains")?
                .into_iter()
                .map(legacy_text)
                .collect::<Result<_>>()?,
        };
        Ok(Rule {
            domains,
            forwarders: references,
        })
    }
}

fn read_rule_array<'a>(
    value: Option<&'a RawValue>,
    field: &'static str,
    group: usize,
    rule: usize,
) -> Result<Vec<&'a RawValue>> {
    let value = value.ok_or(ImportError::MissingRuleField { field, group, rule })?;
    serde_json::from_str(value.get()).map_err(|_| ImportError::InvalidRuleField {
        field,
        group,
        rule,
    })
}

fn legacy_text(value: &RawValue) -> Result<String> {
    let text = value.get();
    match text {
        "null" => Ok(String::new()),
        "true" => Ok("True".into()),
        "false" => Ok("False".into()),
        _ if text.starts_with('"') => serde_json::from_str(text)
            .map_err(|_| ImportError::InvalidConfig("invalid legacy JSON string")),
        _ => Ok(text.into()),
    }
}

fn parse_network(value: &str) -> Result<IpNet> {
    let invalid = || ImportError::InvalidConfig("invalid forwarding network");
    let (address, prefix) = value
        .split_once('/')
        .map_or((value, None), |(address, prefix)| (address, Some(prefix)));
    let address = address
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(address);
    let ip: IpAddr = address.parse().map_err(|_| invalid())?;
    let bits = if ip.is_ipv4() { 32 } else { 128 };
    let prefix = prefix
        .map(str::parse::<u8>)
        .transpose()
        .map_err(|_| invalid())?
        .filter(|prefix| *prefix != 255)
        .unwrap_or(bits);
    Ok(IpNet::new(ip, prefix).map_err(|_| invalid())?.trunc())
}
