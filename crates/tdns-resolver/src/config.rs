use super::{ClientView, Service, backend::Backend, pool::Pool};
use hickory_resolver::proto::{
    dnssec::{
        PublicKey, Verifier,
        rdata::{DNSKEY, DS},
    },
    rr::Name,
    serialize::txt::trust_anchor::{Entry, Parser},
};
use ipnet::IpNet;
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read},
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tdns_policy::forwarding::{
    ForwardGroup, ForwardRule, ForwardTarget, ForwardTransport, ForwardingPolicy,
};
use tdns_transport::TlsKeyExchangePolicy;

/// Only names present in every client view can be selected by a global zone.
#[derive(Clone, Default)]
pub struct ForwarderNames(Arc<BTreeSet<Arc<str>>>);

impl ForwarderNames {
    pub fn contains(&self, name: &str) -> bool {
        self.0.contains(name)
    }
}

pub struct Setup {
    pub forwarder_names: ForwarderNames,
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
    #[serde(default)]
    require_pq_dnssec: bool,
    default: Target,
    #[serde(default)]
    rules: Vec<Rule>,
    #[serde(default)]
    forwarders: Vec<NamedForwarder>,
    #[serde(default)]
    delegations: Vec<Child>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Child {
    zone: String,
    address: SocketAddr,
    source: Option<IpAddr>,
    validate: bool,
    trust_anchor: Option<String>,
}

#[derive(Clone)]
pub(super) struct Binding {
    pub index: usize,
    pub ip: IpAddr,
    anchor: Option<DNSKEY>,
    require_pq_dnssec: bool,
}

impl Binding {
    pub fn accepts(&self, cut: &tdns_engine::Delegation) -> bool {
        // A locally published DS cannot be bypassed by selecting an unsigned
        // route or by reusing a checked result after the parent has changed.
        let pq_advertised = self.require_pq_dnssec
            && cut.signers.iter().any(|record| {
                record.try_borrow::<DS>().is_some_and(|ds| {
                    matches!(
                        ds.data().algorithm(),
                        hickory_resolver::proto::dnssec::Algorithm::MLDSA44
                            | hickory_resolver::proto::dnssec::Algorithm::MTLMLDSA44
                    ) && ds.data().digest_type().is_supported()
                })
            });
        cut.signers.is_empty()
            || self.anchor.as_ref().is_some_and(|key| {
                if pq_advertised
                    && !matches!(
                        key.public_key().algorithm(),
                        hickory_resolver::proto::dnssec::Algorithm::MLDSA44
                            | hickory_resolver::proto::dnssec::Algorithm::MTLMLDSA44
                    )
                {
                    return false;
                }
                let tag = key.calculate_key_tag().ok();
                cut.signers.iter().any(|record| {
                    let Some(ds) = record.try_borrow::<DS>() else {
                        return false;
                    };
                    let ds = ds.data();
                    Some(ds.key_tag()) == tag
                        && ds.algorithm() == key.public_key().algorithm()
                        && ds.covers(&cut.zone, key).unwrap_or(false)
                })
            })
    }
}

fn child_anchor(value: &str) -> io::Result<DNSKEY> {
    let bad = || invalid("expected one supported, active child DNSKEY");
    if value.len() > 8192
        || !value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b" +/=\t".contains(&c))
    {
        return Err(bad());
    }
    let entries = Parser::new(format!(". IN DNSKEY {value}"))
        .parse()
        .map_err(|_| bad())?;
    let [Entry::DNSKEY(record)] = entries.as_slice() else {
        return Err(bad());
    };
    let key = record.data();
    if !matches!(key.flags(), 256 | 257) || !key.algorithm().is_supported() || key.key().is_err() {
        return Err(bad());
    }
    Ok(key.clone())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NamedForwarder {
    name: String,
    target: Target,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    domains: Vec<String>,
    target: Target,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Target {
    pub mode: Mode,
    #[cfg(feature = "dnscrypt")]
    pub stamp: Option<String>,
    pub validate: bool,
    #[serde(skip)]
    pub require_pq_dnssec: bool,
    #[serde(default)]
    pub ecs: bool,
    pub address: Option<SocketAddr>,
    pub source: Option<IpAddr>,
    pub tls_name: Option<String>,
    #[serde(default, alias = "connectionPool")]
    pub connection_pool: Option<tdns_transport::ConnectionPoolSettings>,
    #[serde(default)]
    pub roots: Vec<IpAddr>,
    #[cfg(feature = "fixture-roots")]
    pub fixture_key: Option<[u8; 32]>,
}

pub(super) fn validation_policy(
    require_pq: bool,
) -> hickory_resolver::net::dnssec::ValidationPolicy {
    use hickory_resolver::net::dnssec::ValidationPolicy;
    if require_pq {
        ValidationPolicy::RequireAdvertisedPostQuantum
    } else {
        ValidationPolicy::AnyValid
    }
}

#[derive(Clone, Copy, PartialEq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Mode {
    #[cfg(feature = "dnscrypt")]
    DnsCrypt,
    Iterative,
    Udp,
    Tcp,
    Tls,
    Https,
}

impl Mode {
    fn transport(self) -> io::Result<ForwardTransport> {
        Ok(match self {
            #[cfg(feature = "dnscrypt")]
            Self::DnsCrypt => ForwardTransport::DnsCrypt,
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
    pub foreground_reserved: usize,
    pub prefetch_workers: Option<usize>,
    pub refresh_workers: Option<usize>,
    pub stale_reply_ttl: Option<u32>,
    pub validation_reuse_entries: usize,
    pub validation_reuse_bytes: usize,
    pub waiters: usize,
    pub entries: usize,
    pub cache_bytes: usize,
    pub failure_secs: u32,
    pub stale_retry_secs: u32,
    /// Maximum time one client waits for a lookup, including iterative work.
    pub client_ms: u64,
    /// Maximum lifetime of shared resolver work before it is cancelled.
    pub worker_ms: u64,
    pub stale_secs: u32,
    pub stale_wait_ms: u64,
    pub prefetch_eligibility: u32,
    pub prefetch_trigger: u32,
    pub max_ecs_v4: u8,
    pub max_ecs_v6: u8,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            workers: 64,
            queue: 0,
            foreground_reserved: 0,
            prefetch_workers: None,
            refresh_workers: None,
            stale_reply_ttl: None,
            validation_reuse_entries: 0,
            validation_reuse_bytes: 256 * 1024,
            waiters: 512,
            entries: 4096,
            cache_bytes: 16 * 1024 * 1024,
            failure_secs: 10,
            stale_retry_secs: 10,
            client_ms: 10_000,
            // Keep shared work alive beyond the compatible client deadline so
            // the worker limit does not silently shorten the default window.
            worker_ms: 12_000,
            stale_secs: 0,
            stale_wait_ms: 500,
            prefetch_eligibility: 60,
            prefetch_trigger: 0,
            max_ecs_v4: 24,
            max_ecs_v6: 56,
        }
    }
}

impl Limits {
    /// Reserve a short cleanup margin before the worker's absolute deadline.
    pub(super) fn peer_budget(self) -> Duration {
        // The adapter must finish before the outer worker deadline so a peer
        // timeout retains its cause. Reserve at most 250 ms, or one quarter
        // of a short worker budget, for cancellation and publication.
        let margin = self.worker_ms.div_ceil(4).min(250);
        Duration::from_millis(self.worker_ms.saturating_sub(margin).max(1))
    }
}

pub(super) fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, reason)
}

impl Setup {
    pub fn read(reader: impl Read) -> io::Result<Self> {
        Self::read_with_tls_policy(reader, TlsKeyExchangePolicy::ProviderDefault)
    }

    /// Apply one immutable TLS key-exchange policy to every encrypted route.
    /// Each setup owns its backends and caches, including ECS variants.
    pub fn read_with_tls_policy(
        reader: impl Read,
        tls_policy: TlsKeyExchangePolicy,
    ) -> io::Result<Self> {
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
        if views.is_empty()
            || views
                .iter()
                .map(|view| 1 + view.rules.len() + view.forwarders.len() + view.delegations.len())
                .sum::<usize>()
                > 64
        {
            return Err(invalid(
                "resolver requires 1 to 64 routes including view defaults",
            ));
        }
        if limits.queue > 4096
            || !(1..=1024).contains(&limits.workers)
            || limits.validation_reuse_entries > 256
            || !(1024..=4194304).contains(&limits.validation_reuse_bytes)
            || limits.foreground_reserved > limits.workers
            || limits.prefetch_workers.is_some_and(|n| n > limits.workers)
            || limits.refresh_workers.is_some_and(|n| n > limits.workers)
            || limits.stale_reply_ttl.is_some_and(|n| n > 86400)
            || !(1..=16384).contains(&limits.waiters)
            || !(1..=65536).contains(&limits.entries)
            || !(1024..=268435456).contains(&limits.cache_bytes)
            || !(1..=300).contains(&limits.failure_secs)
            || !(10..=300).contains(&limits.stale_retry_secs)
            || !(1..=30000).contains(&limits.client_ms)
            || !(1..=30000).contains(&limits.worker_ms)
            || limits.stale_secs > 604800
            || (limits.stale_secs > 0 && limits.stale_wait_ms >= limits.client_ms)
            || limits.prefetch_eligibility < 2
            || limits.max_ecs_v4 > 32
            || limits.max_ecs_v6 > 128
        {
            return Err(invalid("invalid resolver capacity, lifetime or deadline"));
        }
        let counters = crate::ResolverCounters::default();
        let encrypted_pools = Arc::new(super::backend::encrypted::Pools::default());
        let mut networks = Vec::new();
        let mut groups = Vec::new();
        let mut backends = Vec::new();
        let mut client_views = Vec::new();
        let mut shared: Option<BTreeSet<Arc<str>>> = None;
        for view in views {
            let network: IpNet = view
                .clients
                .parse()
                .map_err(|_| invalid("invalid resolver client prefix"))?;
            if network != network.trunc() || networks.iter().any(|(n, _)| *n == network) {
                return Err(invalid("noncanonical or duplicate resolver client prefix"));
            }
            networks.push((network, groups.len()));
            let default = backends.len();
            let build = |mut target: Target| {
                target.require_pq_dnssec = view.require_pq_dnssec;
                Backend::build(
                    target,
                    limits,
                    tls_policy,
                    encrypted_pools.clone(),
                    counters.clone(),
                )
            };
            let require_validation = view.default.validate;
            backends.push(build(view.default)?);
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
                backends.push(build(rule.target)?);
            }
            // Each view and named target gets its own backend index. The index
            // also partitions cache entries, coalescing, prefetch and stale data.
            let mut forwarders = BTreeMap::new();
            for NamedForwarder { name, target } in view.forwarders {
                if !tdns_engine::valid_forwarder_name(&name)
                    || forwarders.contains_key(name.as_str())
                {
                    return Err(invalid("invalid or duplicate native forwarder name"));
                }
                let route = ForwardTarget {
                    transport: target.mode.transport()?,
                    endpoint: backends.len().to_string(),
                    validate_dnssec: target.validate,
                };
                forwarders.insert(
                    Arc::<str>::from(name),
                    Arc::<[ForwardTarget]>::from([route]),
                );
                backends.push(build(target)?);
            }
            match &mut shared {
                Some(names) => names.retain(|name| forwarders.contains_key(name)),
                None => shared = Some(forwarders.keys().cloned().collect()),
            }
            // End the range accessible to ForwardRoute before adding children.
            let end = backends.len();
            let mut delegations = BTreeMap::new();
            for child in view.delegations {
                let zone = Name::from_ascii(&child.zone)
                    .map_err(|_| invalid("invalid child name"))?
                    .to_lowercase();
                if !child.zone.is_ascii()
                    || !zone.is_fqdn()
                    || zone.is_root()
                    || zone.iter().any(|label| label == b"*")
                    || delegations.contains_key(&zone)
                    || (require_validation && !child.validate)
                    || child.validate != child.trust_anchor.is_some()
                {
                    return Err(invalid(
                        "invalid or duplicate child zone or validation policy",
                    ));
                }
                let anchor = child
                    .trust_anchor
                    .as_deref()
                    .map(child_anchor)
                    .transpose()?;
                let index = backends.len();
                backends.push(Backend::child(
                    &zone,
                    child.address,
                    child.source,
                    anchor.as_ref(),
                    limits,
                    validation_policy(view.require_pq_dnssec),
                    counters.clone(),
                )?);
                delegations.insert(
                    zone,
                    Binding {
                        index,
                        ip: child.address.ip(),
                        anchor,
                        require_pq_dnssec: view.require_pq_dnssec,
                    },
                );
            }
            client_views.push(ClientView {
                network,
                group: network.to_string(),
                default,
                end,
                delegations,
                forwarders,
            });
            groups.push(ForwardGroup {
                name: network.to_string(),
                enabled: true,
                rules,
                upstream_files: Vec::new(),
            });
        }
        Ok(Self {
            forwarder_names: ForwarderNames(Arc::new(shared.unwrap_or_default())),
            clients: networks.iter().map(|(net, _)| *net).collect(),
            policy: ForwardingPolicy::new(networks, groups)
                .ok_or_else(|| invalid("invalid resolver views"))?,
            service: Service {
                views: client_views,
                pool: Pool::new(backends, limits),
                connection_budget: encrypted_pools.connection_budget(),
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    #[test]
    fn s01_resource_001_configured_client_deadline_preserves_iterative_window() {
        let limits = Limits::default();
        assert_eq!(limits.client_ms, 10_000);
        assert_eq!(limits.worker_ms, 12_000);
        assert_eq!(limits.peer_budget(), Duration::from_millis(11_750));

        let setup = Setup::read(
            json!({
                "limits": {"client_ms": 10_000, "worker_ms": 12_000},
                "views": [{
                    "clients": "127.0.0.1/32",
                    "default": {
                        "mode": "udp",
                        "address": "127.0.0.1:53",
                        "validate": false
                    }
                }]
            })
            .to_string()
            .as_bytes(),
        );
        assert!(
            setup.is_ok(),
            "the original 10-second client window must be configurable"
        );
    }

    #[test]
    fn s01_resource_001_native_report_samples_enabled_validation_reuse_budget() {
        let setup = Setup::read(
            json!({
                "limits": {"validation_reuse_entries": 8, "validation_reuse_bytes": 65536},
                "views": [{
                    "clients": "127.0.0.2/32",
                    "default": {"mode": "udp", "address": "127.0.0.1:53", "validate": true}
                }]
            })
            .to_string()
            .as_bytes(),
        )
        .unwrap();
        let snapshot = setup.service.resource_monitor().snapshot();
        assert_eq!(snapshot.hickory_resolver_instances, Some(2));
        assert_eq!(snapshot.hickory_resolver_response_cache_capacity, Some(0));
        assert_eq!(snapshot.hickory_resolver_validation_cache_entries, Some(0));
        assert_eq!(
            snapshot.hickory_resolver_validation_cache_capacity,
            Some(1_048_576)
        );
        assert_eq!(
            snapshot.hickory_resolver_mtl_ladder_cache_entry_capacity,
            Some(64)
        );
        assert_eq!(
            snapshot.hickory_resolver_mtl_ladder_cache_byte_capacity,
            Some(1_048_576)
        );
        assert_eq!(snapshot.validation_reuse_routes, 1);
        assert_eq!(snapshot.validation_reuse_entry_limit, 8);
        assert_eq!(snapshot.validation_reuse_byte_limit, 65536);
        assert_eq!(snapshot.validation_reuse_entries, Some(0));
        assert_eq!(snapshot.validation_reuse_reserved_bytes, Some(0));
        let mut report = Vec::new();
        snapshot.write(&mut report).unwrap();
        let report = String::from_utf8(report).unwrap();
        assert!(report.contains("validation_reuse_routes=1"));
        assert!(report.contains("validation_reuse_entry_limit=8"));
        assert!(report.contains("validation_reuse_byte_limit=65536"));
        assert!(report.contains("validation_reuse_entries=0"));
        assert!(report.contains("validation_reuse_reserved_bytes=0"));
        assert!(report.contains("hickory_cache_ownership version=2 "));
    }

    #[tokio::test]
    async fn s01_resource_001_native_monitor_shares_budget_without_retaining_pools() {
        let target = json!({"mode":"tls","address":"127.0.0.1:853","tls_name":"localhost","validate":false,"connection_pool":{"maxConnections":1}});
        let setup = Setup::read(
            json!({"views":[
                {"clients":"127.0.0.2/32","default":target},
                {"clients":"127.0.0.3/32","default":target}
            ]})
            .to_string()
            .as_bytes(),
        )
        .unwrap();
        let monitor = setup.service.resource_monitor();
        let budget = &setup.service.connection_budget;
        let upstream = budget
            .upstream(
                tdns_transport::Transport::Dot,
                "127.0.0.1:853".parse().unwrap(),
                tdns_transport::ConnectionPoolSettings::new(
                    1,
                    1,
                    Duration::from_secs(10),
                    Duration::from_secs(60),
                )
                .unwrap(),
            )
            .unwrap();
        let permit = upstream
            .acquire(tokio::time::Instant::now() + Duration::from_secs(1))
            .await
            .unwrap();
        let snapshot = monitor.snapshot();
        assert_eq!(snapshot.workers_in_use, 0);
        assert_eq!(snapshot.managed_connections.reserved, 1);
        assert_eq!(
            snapshot.managed_connections.upstreams.unwrap().registered,
            1
        );
        assert!(!snapshot.quiescent());
        drop((permit, upstream, setup));
        assert!(monitor.snapshot().quiescent());
    }

    #[test]
    fn s03_pool_lifecycle_001_native_settings_validate_transport_and_endpoint_aliases() {
        let target = json!({"mode":"tls","address":"127.0.0.1:853","tls_name":"localhost","validate":false,"connection_pool":{"maxConnections":1}});
        let read = |targets: Vec<Value>| {
            Setup::read(json!({"views":targets.into_iter().enumerate().map(|(i,target)| json!({"clients":format!("127.0.0.{}/32",i+2),"default":target})).collect::<Vec<_>> ()}).to_string().as_bytes())
        };
        read(vec![target.clone(), target.clone()]).unwrap();
        for mapped in [false, true] {
            let mut other = target.clone();
            other["connection_pool"]["maxConnections"] = json!(2);
            if mapped {
                other["address"] = json!("[::ffff:127.0.0.1]:853");
            }
            assert!(read(vec![target.clone(), other]).is_err());
        }
        let mut default_alias = target.clone();
        default_alias
            .as_object_mut()
            .unwrap()
            .remove("connection_pool");
        assert!(read(vec![target.clone(), default_alias]).is_err());
        for mode in ["udp", "tcp", "iterative"] {
            let mut other = target.clone();
            other["mode"] = json!(mode);
            assert!(read(vec![other]).is_err());
        }
        let mut camel = target.clone();
        camel["connectionPool"] = camel
            .as_object_mut()
            .unwrap()
            .remove("connection_pool")
            .unwrap();
        read(vec![camel]).unwrap();
        let mut invalid = target;
        invalid["connection_pool"]["idleTimeoutMs"] = json!(0);
        assert!(read(vec![invalid]).is_err());
    }

    #[tokio::test]
    async fn s05_pq_dnssec_002_requires_validation_on_every_route_in_the_view() {
        let target = json!({"mode":"udp","address":"127.0.0.1:8854","validate":true});
        let view = json!({
            "clients":"127.0.0.0/8", "require_pq_dnssec":true, "default":target,
            "rules":[{"domains":["example.com"],"target":target}],
            "forwarders":[{"name":"secure","target":target}]
        });
        let read = |view| Setup::read(json!({"views":[view]}).to_string().as_bytes());
        read(view.clone()).unwrap_or_else(|error| panic!("valid PQ view rejected: {error}"));
        for path in [
            "/default/validate",
            "/rules/0/target/validate",
            "/forwarders/0/target/validate",
        ] {
            let mut candidate = view.clone();
            *candidate.pointer_mut(path).unwrap() = json!(false);
            assert!(
                read(candidate).is_err(),
                "accepted a nonvalidating route at {path}"
            );
        }
        let mut candidate = view.clone();
        candidate["require_pq_dnssec"] = json!("true");
        assert!(read(candidate).is_err());
        let mut candidate = view;
        candidate["default"]["require_pq_dnssec"] = json!(false);
        assert!(
            read(candidate).is_err(),
            "accepted a per-target policy override"
        );
    }

    #[test]
    fn native_ecs_requires_an_explicit_supported_forwarder_and_accepts_zero_caps() {
        let read = |target: Value, limits: Value| {
            Setup::read(
                json!({"views":[{"clients":"127.0.0.0/8", "default":target}],
                "limits":limits})
                .to_string()
                .as_bytes(),
            )
        };
        let forward = json!({"mode":"udp","address":"127.0.0.1:8854","validate":false,"ecs":true});
        assert!(read(forward.clone(), json!({})).is_ok());
        assert!(read(forward.clone(), json!({"max_ecs_v4":33})).is_err());
        assert!(read(forward.clone(), json!({"max_ecs_v6":129})).is_err());
        assert!(read(forward.clone(), json!({"max_ecs_v4":0})).is_ok());
        assert!(read(forward.clone(), json!({"max_ecs_v6":0})).is_ok());
        let iterative =
            json!({"mode":"iterative","roots":["127.0.0.1"],"validate":false,"ecs":true});
        assert!(read(iterative, json!({})).is_err());
        let dot = json!({"mode":"tls","address":"127.0.0.1:8854","tls_name":"dns.example.","validate":false,"ecs":true});
        assert!(read(dot, json!({})).is_ok());
        let doh = json!({"mode":"https","address":"127.0.0.1:8854","tls_name":"dns.example.","validate":false,"ecs":true});
        assert!(read(doh, json!({})).is_ok());
        #[cfg(feature = "dnscrypt")]
        {
            let stamp = "sdns://AQAAAAAAAAAACTE5Mi4wLjIuMSDXWpgBgrEKt9VL_tPJZAc6DuFy89qmIyWvAhpo9wdRGgkyLmV4YW1wbGU";
            let crypt = json!({"mode":"dnscrypt","stamp":stamp,"validate":false,"ecs":true});
            assert!(read(crypt, json!({})).is_err());
        }
    }

    #[test]
    fn parent_ds_requires_tag_algorithm_and_digest_for_the_bound_child() {
        use hickory_resolver::proto::rr::{RData, Record, RecordType};
        // Independent dnspython SHA-256 digest over child.example. and
        // synthetic Ed25519 public octets 0..31, flags 256.
        let mut binding = Binding {
            index: 1,
            require_pq_dnssec: false,
            ip: IpAddr::from([127, 0, 0, 19]),
            anchor: Some(
                child_anchor("256 3 15 AAECAwQFBgcICQoLDA0ODxAREhMUFRYX GBkaGxwdHh8=").unwrap(),
            ),
        };
        let zone = Name::from_ascii("child.example.").unwrap();
        let digest = "54c03f67622481b20b52da87adff14fe4d121420e225c45c8e25aeb5eaa97506";
        let ds = |fields: &str, hash: &str| {
            Record::from_rdata(
                zone.clone(),
                60,
                RData::try_from_str(RecordType::DS, &format!("{fields} 2 {hash}")).unwrap(),
            )
        };
        let mut cut = tdns_engine::Delegation {
            zone: zone.clone(),
            addresses: vec![binding.ip],
            generation: 1,
            signers: Vec::new(),
        };
        for mismatch in [
            ds("62734 15", digest),
            ds("62735 13", digest),
            ds("62735 15", &"00".repeat(32)),
        ] {
            cut.signers.push(mismatch);
            assert!(!binding.accepts(&cut));
        }
        cut.signers.push(ds("62735 15", digest));
        assert!(binding.accepts(&cut));
        binding.require_pq_dnssec = true;
        assert!(binding.accepts(&cut));
        cut.signers.push(ds("62735 18", digest));
        assert!(
            !binding.accepts(&cut),
            "PQ parent DS must not select a classical-only child anchor"
        );
        binding.require_pq_dnssec = false;
        assert!(binding.accepts(&cut), "ordinary mixed-DS policy changed");
    }

    #[tokio::test]
    async fn child_routes_require_an_exact_cut_and_consistent_trust_policy() {
        let config = |delegations: Vec<Value>, validate: bool| {
            let bytes = serde_json::to_vec(&json!({"views":[{
                "clients":"127.0.0.1/32",
                "default":{"mode":"udp","address":"127.0.0.1:8854","validate":validate},
                "delegations":delegations
            }]}))
            .unwrap();
            Setup::read(bytes.as_slice())
        };
        let child = |name: &str| json!({"zone":name,"address":"127.0.0.19:53","validate":false});
        let route = child("child.example.");
        assert!(config(vec![route.clone()], false).is_ok());
        assert!(config(vec![route.clone()], true).is_err());
        assert!(config(vec![route.clone(), child("CHILD.EXAMPLE.")], false).is_err());
        for name in [".", "*.example.", "child.*.example.", "child.example", ""] {
            assert!(config(vec![child(name)], false).is_err());
        }
        for (field, value) in [
            ("address", json!("0.0.0.0:53")),
            ("address", json!("127.0.0.19:0")),
            ("source", json!("::1")),
            ("validate", json!(true)),
            ("trust_anchor", json!("256 3 15 AQID")),
            ("mode", json!("udp")),
        ] {
            let mut item = route.clone();
            item[field] = value;
            assert!(config(vec![item], false).is_err());
        }
        let mut signed = route;
        signed["validate"] = json!(true);
        for key in [
            "",
            "256 3 250 AQID",
            "256 3 15 AQID",
            "0 3 15 AQID",
            "256 2 15 AQID",
        ] {
            signed["trust_anchor"] = json!(key);
            assert!(config(vec![signed.clone()], true).is_err());
        }
        let mut routes = (0..63)
            .map(|id| child(&format!("child-{id}.example.")))
            .collect::<Vec<_>>();
        assert!(config(routes.clone(), false).is_ok());
        routes.push(child("extra.example."));
        assert!(config(routes, false).is_err());
    }

    #[tokio::test]
    async fn native_forwarders_share_the_route_budget_and_require_unique_names_per_view() {
        let address = json!({"mode":"udp","address":"127.0.0.1:8854","validate":false});
        let named = |name: &str| json!({"name":name,"target":address});
        let config = |forwarders: Vec<Value>| {
            let bytes = serde_json::to_vec(&json!({"views":[{
                "clients":"127.0.0.1/32","default":address,"forwarders":forwarders,
                "rules":[{"domains":["*"],"target":address}]
            }]}))
            .unwrap();
            Setup::read(bytes.as_slice())
        };
        let names = |count| {
            (0..count)
                .map(|id| named(&format!("route-{id}")))
                .collect::<Vec<_>>()
        };
        let setup = config(names(62)).unwrap();
        assert!(setup.forwarder_names.contains("route-61"));
        assert!(!setup.forwarder_names.contains("route-62"));
        assert!(config(names(63)).is_err());
        assert!(config(vec![named("blue"), named("blue")]).is_err());
        assert!(config(vec![named("wire.name")]).is_err());
        assert!(
            config(vec![
                json!({"name":"iter","target":{"mode":"iterative","validate":true}})
            ])
            .is_err()
        );
    }
}

#[cfg(feature = "dnscrypt")]
#[test]
fn dnscrypt_route_requires_one_pinned_endpoint() {
    use serde_json::json;
    let stamp = "sdns://AQAAAAAAAAAACTE5Mi4wLjIuMSDXWpgBgrEKt9VL_tPJZAc6DuFy89qmIyWvAhpo9wdRGgkyLmV4YW1wbGU";
    let read = |target| {
        Setup::read(
            json!({"views":[{"clients":"127.0.0.1/32","default":target}]})
                .to_string()
                .as_bytes(),
        )
    };
    let mut target = json!({"mode":"dnscrypt","validate":true,"stamp":stamp});
    assert!(read(target.clone()).is_ok());
    target["address"] = json!("127.0.0.1:53");
    assert!(read(target.clone()).is_err());
    target["mode"] = json!("udp");
    assert!(read(target).is_err());
    assert!(read(json!({"mode":"dnscrypt","validate":false})).is_err());
}
