//! Bounded recursive and forwarding service for the DNS dispatcher.
mod backend;
mod config;
mod pool;
mod reply;

pub use config::Setup;
use hickory_resolver::proto::op::{Message, Query};
use ipnet::IpNet;
use reply::Failure;
use tdns_engine::{ForwardRoute, Resolve, SilentDrop};
use tdns_transport::Ingress;
use tdns_wire::datagram::Datagram;

#[derive(Clone, Hash, PartialEq, Eq)]
struct Key {
    route: usize,
    query: Query,
    unchecked: bool,
}

pub struct Service {
    defaults: Vec<(IpNet, usize)>,
    pool: pool::Pool,
}

impl Resolve for Service {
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
        let client = ingress.peer.ip().to_canonical();
        let Some((network, default)) = self
            .defaults
            .iter()
            .filter(|(net, _)| net.contains(&client))
            .max_by_key(|(net, _)| net.prefix_len())
        else {
            return Ok(None);
        };
        let index = match route {
            None => *default,
            Some(selection) => {
                let [target] = selection.targets.as_ref() else {
                    return Ok(None);
                };
                let Ok(index) = target.endpoint.parse::<usize>() else {
                    return Ok(None);
                };
                let end = self
                    .defaults
                    .iter()
                    .map(|(_, i)| *i)
                    .find(|i| i > default)
                    .unwrap_or(usize::MAX);
                if selection.network != *network
                    || index <= *default
                    || index >= end
                    || self.pool.validates(index) != Some(target.validate_dnssec)
                {
                    return Ok(None);
                }
                index
            }
        };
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
