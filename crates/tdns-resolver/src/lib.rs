//! Bounded recursive and forwarding service for the DNS dispatcher.
mod backend;
mod config;
mod pool;
mod reply;

pub use config::{ForwarderNames, Setup};
use hickory_resolver::proto::{
    op::{Message, Query},
    rr::Name,
};
use ipnet::IpNet;
use reply::Failure;
use std::{collections::BTreeMap, sync::Arc};
use tdns_engine::{Delegation, ForwardRoute, Resolve, SilentDrop};
use tdns_policy::forwarding::ForwardTarget;
use tdns_transport::Ingress;
use tdns_wire::datagram::Datagram;

#[derive(Clone, Hash, PartialEq, Eq)]
struct Key {
    route: usize,
    // Zero for ordinary routes. A new parent publication cannot reuse
    // child answers, stale data or pending work from its predecessor.
    generation: u64,
    query: Query,
    unchecked: bool,
}

struct ClientView {
    network: IpNet,
    group: String,
    default: usize,
    end: usize,
    forwarders: BTreeMap<Arc<str>, Arc<[ForwardTarget]>>,
    delegations: BTreeMap<Name, config::Binding>,
}

pub struct Service {
    views: Vec<ClientView>,
    pool: pool::Pool,
}

impl Service {
    fn view(&self, ingress: Ingress) -> Option<&ClientView> {
        let client = ingress.peer.ip().to_canonical();
        self.views
            .iter()
            .filter(|v| v.network.contains(&client))
            .max_by_key(|v| v.network.prefix_len())
    }
}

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
        let index = match route {
            None => view.default,
            Some(selection) => {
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
                index
            }
        };
        self.lookup(request, ingress, index, 0).await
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
        let key = Key {
            route: index,
            generation,
            query: question.clone(),
            unchecked: incoming.metadata.checking_disabled
                && self.pool.validates(index) == Some(true),
        };
        let result = self.pool.lookup(key, ingress.deadline).await;
        if matches!(result, Err(Failure::Busy)) {
            return Err(SilentDrop);
        }
        Ok(reply::render(&incoming, result))
    }
}
