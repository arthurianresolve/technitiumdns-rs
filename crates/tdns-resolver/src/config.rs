use super::{Service, backend::Backend, pool::Pool};
use ipnet::IpNet;
use serde::Deserialize;
use std::{
    io::{self, Read},
    net::{IpAddr, SocketAddr},
};
use tdns_policy::forwarding::{
    ForwardGroup, ForwardRule, ForwardTarget, ForwardTransport, ForwardingPolicy,
};

pub struct Setup {
    pub clients: Vec<IpNet>,
    pub policy: ForwardingPolicy,
    pub service: Service,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    views: Vec<View>,
    #[serde(default)]
    limits: Limits,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct View {
    clients: String,
    default: Target,
    #[serde(default)]
    rules: Vec<Rule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    domains: Vec<String>,
    target: Target,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Target {
    pub mode: Mode,
    pub validate: bool,
    pub address: Option<SocketAddr>,
    pub source: Option<IpAddr>,
    pub tls_name: Option<String>,
    #[serde(default)]
    pub roots: Vec<IpAddr>,
    #[cfg(feature = "fixture-roots")]
    pub fixture_key: Option<[u8; 32]>,
}

#[derive(Clone, Copy, PartialEq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Mode {
    Iterative,
    Udp,
    Tcp,
    Tls,
    Https,
}

impl Mode {
    fn transport(self) -> io::Result<ForwardTransport> {
        Ok(match self {
            Self::Udp => ForwardTransport::Udp,
            Self::Tcp => ForwardTransport::Tcp,
            Self::Tls => ForwardTransport::Tls,
            Self::Https => ForwardTransport::Https,
            Self::Iterative => return Err(invalid("a conditional rule requires a forwarder")),
        })
    }
}

#[derive(Clone, Copy, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Limits {
    pub workers: usize,
    pub queue: usize,
    pub waiters: usize,
    pub entries: usize,
    pub cache_bytes: usize,
    pub client_ms: u64,
    pub worker_ms: u64,
    pub stale_secs: u32,
    pub stale_wait_ms: u64,
    pub prefetch_eligibility: u32,
    pub prefetch_trigger: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            workers: 64,
            queue: 0,
            waiters: 512,
            entries: 4096,
            cache_bytes: 16 * 1024 * 1024,
            client_ms: 2500,
            worker_ms: 4000,
            stale_secs: 0,
            stale_wait_ms: 500,
            prefetch_eligibility: 60,
            prefetch_trigger: 0,
        }
    }
}

pub(super) fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, reason)
}

impl Setup {
    pub fn read(reader: impl Read) -> io::Result<Self> {
        const MAX_BYTES: u64 = 128 * 1024;
        let mut buf = Vec::new();
        reader.take(MAX_BYTES + 1).read_to_end(&mut buf)?;
        if buf.len() as u64 > MAX_BYTES {
            return Err(invalid("resolver configuration exceeds 128 KiB"));
        }
        let Config { views, limits } = serde_json::from_slice(&buf).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "invalid resolver configuration at line {} column {}",
                    e.line(),
                    e.column()
                ),
            )
        })?;
        if views.is_empty() || views.iter().map(|view| 1 + view.rules.len()).sum::<usize>() > 64 {
            return Err(invalid(
                "resolver requires 1 to 64 routes including view defaults",
            ));
        }
        if limits.queue > 4096
            || !(1..=1024).contains(&limits.workers)
            || !(1..=16384).contains(&limits.waiters)
            || !(1..=65536).contains(&limits.entries)
            || !(1024..=268435456).contains(&limits.cache_bytes)
            || !(1..=2900).contains(&limits.client_ms)
            || !(1..=30000).contains(&limits.worker_ms)
            || limits.stale_secs > 604800
            || (limits.stale_secs > 0 && limits.stale_wait_ms >= limits.client_ms)
            || limits.prefetch_eligibility < 2
        {
            return Err(invalid("invalid resolver capacity, lifetime or deadline"));
        }
        let mut networks = Vec::new();
        let mut groups = Vec::new();
        let mut backends = Vec::new();
        let mut defaults = Vec::new();
        for view in views {
            let network: IpNet = view
                .clients
                .parse()
                .map_err(|_| invalid("invalid resolver client prefix"))?;
            if network != network.trunc() || networks.iter().any(|(n, _)| *n == network) {
                return Err(invalid("noncanonical or duplicate resolver client prefix"));
            }
            networks.push((network, groups.len()));
            defaults.push((network, backends.len()));
            backends.push(Backend::build(view.default, limits)?);
            let mut rules = Vec::new();
            for rule in view.rules {
                if rule.domains.is_empty() {
                    return Err(invalid("empty resolver rule"));
                }
                let target = ForwardTarget {
                    transport: rule.target.mode.transport()?,
                    endpoint: backends.len().to_string(),
                    validate_dnssec: rule.target.validate,
                };
                rules.push(
                    ForwardRule::new(rule.domains, vec![target])
                        .ok_or_else(|| invalid("invalid forwarding rule"))?,
                );
                backends.push(Backend::build(rule.target, limits)?);
            }
            groups.push(ForwardGroup {
                name: network.to_string(),
                enabled: true,
                rules,
                upstream_files: Vec::new(),
            });
        }
        Ok(Self {
            clients: networks.iter().map(|(net, _)| *net).collect(),
            policy: ForwardingPolicy::new(networks, groups)
                .ok_or_else(|| invalid("invalid resolver views"))?,
            service: Service {
                defaults,
                pool: Pool::new(backends, limits),
            },
        })
    }
}
