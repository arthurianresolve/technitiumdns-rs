//! Bounded recursive and forwarding service for the DNS dispatcher.
#[path = "backend.rs"]
mod backend;
#[path = "config.rs"]
mod config;
#[path = "pool.rs"]
mod pool;
#[path = "reply.rs"]
mod reply;

pub use config::{ForwarderNames, Setup};
use hickory_resolver::proto::{
    op::{Message, Query, ResponseCode},
    rr::Name,
};
use ipnet::IpNet;
pub use pool::{NativePersistentCacheSnapshot, ResourceMonitor, ResourceSnapshot};
use reply::Failure;
use std::{collections::BTreeMap, future::Future, net::IpAddr, sync::Arc};
use tdns_engine::{Delegation, ForwardRoute, Resolve, SilentDrop};
use tdns_policy::forwarding::ForwardTarget;
use tdns_transport::{Ingress, Transport};
use tdns_wire::datagram::Datagram;

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct Key {
    route: usize,
    generation: u64,
    query: Query,
    unchecked: bool,
    // A DO=0 caller may use a plain fallback answer; DO=1 requires a
    // signature-capable upstream response for a reusable cache hit.
    need_signatures: bool,
    // This is the outbound, privacy-capped source, not a private policy view.
    ecs: Option<IpNet>,
    client_source: Option<u8>,
}

// Match the pinned server's private-address policy for an explicit client ECS,
// with 0/8 suppressed as an extra privacy guard. Preserve synthetic TEST-NET
// ECS observations used by the Q043 fixtures.
fn private_ecs_source(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(ip) => {
            let [a, b, _, _] = ip.octets();
            a == 0
                || a == 10
                || a == 127
                || (a == 100 && b & 0xc0 == 64)
                || (a == 169 && b == 254)
                || (a == 172 && b & 0xf0 == 16)
                || (a == 192 && b == 168)
        }
        IpAddr::V6(ip) => ip.octets()[0] & 0xe0 != 0x20,
    }
}

// Inferred ECS would disclose an address the client did not supply. Use a
// stricter public-unicast check for the socket source.
fn routable_ecs_source(address: IpAddr) -> bool {
    if private_ecs_source(address) {
        return false;
    }
    match address.to_canonical() {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !(a >= 224
                || (a == 192 && ((b == 0 && (c == 0 || c == 2)) || (b == 88 && c == 99)))
                || (a == 198 && ((b & 0xfe) == 18 || (b == 51 && c == 100)))
                || (a == 203 && b == 0 && c == 113))
        }
        IpAddr::V6(ip) => {
            let octets = ip.octets();
            octets[0] & 0xe0 == 0x20
                && !(octets[0] == 0x20
                    && octets[1] == 0x01
                    && octets[2] == 0x0d
                    && octets[3] == 0xb8)
                && !(octets[0] == 0x20 && octets[1] == 0x01 && octets[2] <= 1)
        }
    }
}

#[derive(Clone)]
struct ClientView {
    network: IpNet,
    group: String,
    default: usize,
    end: usize,
    forwarders: BTreeMap<Arc<str>, Arc<[ForwardTarget]>>,
    delegations: BTreeMap<Name, config::Binding>,
}

#[derive(Clone)]
pub struct Service {
    views: Vec<ClientView>,
    pool: pool::Pool,
    connection_budget: Arc<tdns_transport::ConnectionBudget>,
}

impl Service {
    /// Enable experimental persistence for fresh unsigned A and AAAA answers,
    /// including SOA-backed NXDOMAIN and NODATA, on direct, nonvalidating UDP
    /// or TCP routes. The policy digest must cover the effective resolver configuration.
    pub fn enable_persistent_cache(
        &mut self,
        path: impl Into<std::path::PathBuf>,
        policy: [u8; 32],
    ) -> std::io::Result<crate::PersistentCacheRestore> {
        self.pool.enable_persistent_cache(path, policy)
    }

    /// Save the current native resolver persistence snapshot, if configured.
    pub async fn persist_cache(&self) -> std::io::Result<()> {
        self.pool
            .persist_cache(crate::persistent_cache::SaveMode::Always)
            .await?;
        Ok(())
    }

    /// Save a periodic snapshot after an admission, removal or fresh expiry.
    ///
    /// Returns `Ok(false)` when persistence is disabled or the last successful
    /// snapshot still applies. Use [`Self::persist_cache`] to force a save.
    pub async fn persist_cache_if_changed(&self) -> std::io::Result<bool> {
        self.pool
            .persist_cache(crate::persistent_cache::SaveMode::IfChanged)
            .await
    }

    /// Whether this service has native answer-cache persistence configured.
    pub fn has_persistent_cache(&self) -> bool {
        self.pool.has_persistent_cache()
    }

    pub fn resource_monitor(&self) -> ResourceMonitor {
        self.pool.resource_monitor(self.connection_budget.clone())
    }
    pub fn counters(&self) -> crate::ResolverCounters {
        self.pool.counters.clone()
    }

    fn view(&self, ingress: Ingress) -> Option<&ClientView> {
        let client = ingress.peer.ip().to_canonical();
        self.views
            .iter()
            .filter(|v| v.network.contains(&client))
            .max_by_key(|v| v.network.prefix_len())
    }
}

#[cfg(test)]
#[path = "native/ecs_tests.rs"]
mod ecs_tests;

#[cfg(test)]
#[path = "native/do_tests.rs"]
mod do_tests;

impl Resolve for Service {
    fn delegation(
        &self,
        request: &Datagram,
        ingress: Ingress,
        cut: Delegation,
    ) -> Option<impl Future<Output = Result<Option<Datagram>, SilentDrop>> + Send> {
        let binding = self.view(ingress)?.delegations.get(&cut.zone)?;
        if !cut.addresses.contains(&binding.ip) {
            return None;
        }
        Some(async move {
            if !binding.accepts(&cut) {
                return Ok(None);
            }
            self.lookup(request, ingress, binding.index, cut.generation)
                .await
        })
    }

    fn zone_route(&self, ingress: Ingress, name: &str) -> Option<ForwardRoute<'_>> {
        let view = self.view(ingress)?;
        let (rule, targets) = view.forwarders.get_key_value(name)?;
        Some(ForwardRoute {
            network: view.network,
            group: &view.group,
            rule: Arc::clone(rule),
            targets: Arc::clone(targets),
        })
    }

    async fn resolve(
        &self,
        request: &Datagram,
        ingress: Ingress,
        route: Option<ForwardRoute<'_>>,
    ) -> Option<Datagram> {
        self.resolve_or_drop(request, ingress, route)
            .await
            .ok()
            .flatten()
    }

    async fn resolve_or_drop(
        &self,
        request: &Datagram,
        ingress: Ingress,
        route: Option<ForwardRoute<'_>>,
    ) -> Result<Option<Datagram>, SilentDrop> {
        let Some(view) = self.view(ingress) else {
            return Ok(None);
        };
        let Some(selection) = route else {
            return self.lookup(request, ingress, view.default, 0).await;
        };
        let [target] = selection.targets.as_ref() else {
            return Ok(None);
        };
        let Ok(index) = target.endpoint.parse::<usize>() else {
            return Ok(None);
        };
        if selection.network != view.network
            || index <= view.default
            || index >= view.end
            || self.pool.validates(index) != Some(target.validate_dnssec)
        {
            return Ok(None);
        }
        let mut response = self.lookup(request, ingress, index, 0).await?;
        // Negative Trust Anchor describes a forwarding exception to this
        // view's validation policy. CD and cache state do not select it.
        if !target.validate_dnssec
            && self.pool.validates(view.default) == Some(true)
            && let Some(reply) = &mut response
            && reply.has_edns()
        {
            reply
                .append_response_ede(&33u16.to_be_bytes())
                .and_then(|()| reply.fit_response_ede())
                .map_err(|_| SilentDrop)?;
        }
        Ok(response)
    }
}

impl Service {
    async fn lookup(
        &self,
        request: &Datagram,
        ingress: Ingress,
        index: usize,
        generation: u64,
    ) -> Result<Option<Datagram>, SilentDrop> {
        let Ok(payload) = request.encode_public() else {
            return Ok(None);
        };
        let Ok(incoming) = Message::from_vec(&payload) else {
            return Ok(None);
        };
        let [question] = incoming.queries.as_slice() else {
            return Ok(None);
        };
        if self.pool.ecs_enabled(index)
            && question.query_class() != hickory_resolver::proto::rr::DNSClass::IN
            && !matches!(request.request_ecs(), Ok(None))
        {
            return Ok(Some(request.reply(ResponseCode::FormErr, true, 1232)));
        }
        let (ecs, lookup_address, client_source) = if self.pool.ecs_enabled(index)
            && question.query_class() == hickory_resolver::proto::rr::DNSClass::IN
        {
            let Ok(client) = request.request_ecs() else {
                return Ok(Some(request.reply(ResponseCode::FormErr, true, 1232)));
            };
            let peer = ingress.peer.ip().to_canonical();
            let address = client.map_or(peer, |client| client.address);
            let maximum = self.pool.ecs_maximum(address);
            let source = client.map_or(maximum, |client| client.source_prefix.min(maximum));
            let send_ecs = client.map_or(routable_ecs_source(peer), |client| {
                client.source_prefix == 0 || !private_ecs_source(client.address)
            });
            let outbound = if send_ecs {
                IpNet::new(address, source)
                    .ok()
                    .map(|network| network.trunc())
            } else {
                None
            };
            let lookup = client.map_or(peer, |client| {
                if IpNet::new(client.address, client.source_prefix)
                    .is_ok_and(|network| network.contains(&peer))
                {
                    peer
                } else {
                    client.address
                }
            });
            (
                outbound,
                Some(lookup),
                client.map(|client| client.source_prefix),
            )
        } else {
            (None, None, None)
        };
        let client_ecs_query = client_source.is_some();
        let key = Key {
            route: index,
            generation,
            query: question.clone(),
            unchecked: incoming.metadata.checking_disabled
                && self.pool.validates(index) == Some(true),
            need_signatures: !self.pool.has_plain_fallback(index)
                || incoming.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok),
            ecs,
            client_source: if ecs.is_some() { client_source } else { None },
        };
        let result = self
            .pool
            .lookup_with_request(
                key,
                lookup_address,
                ingress.deadline,
                request,
                if matches!(ingress.transport, Transport::Udp | Transport::DnsCryptUdp) {
                    1232
                } else {
                    u16::MAX
                },
            )
            .await;
        if matches!(result, Err(Failure::Busy)) {
            return Err(SilentDrop);
        }
        Ok(reply::render(&incoming, result, client_ecs_query))
    }
}
