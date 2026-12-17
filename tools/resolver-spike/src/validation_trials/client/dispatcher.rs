//! Exercise the workspace dispatcher and its route selection with the live resolver.
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use hickory_resolver::proto::{
    dnssec::TrustAnchors,
    op::{Message, ResponseCode},
};
use tdns_engine::{Dispatcher, ForwardRoute, Lookup, Resolve};
use tdns_policy::forwarding::{
    ForwardGroup, ForwardRule, ForwardTarget, ForwardTransport, ForwardingPolicy,
};
use tdns_transport::{ClientRequest, Ingress, Transport};
use tdns_wire::datagram::Datagram;
use tokio::sync::Mutex;

use super::{Entry, resolve};
use crate::{LOOKUP_BOUND, ROUTES, require};

pub(super) struct Local;
impl Lookup for Local {
    async fn lookup(&self, _: &Datagram, _: Ingress) -> Option<Datagram> {
        None
    }
}

// A slot belongs to one immutable (view, endpoint, policy, trust anchor) tuple.
// The trial only admits one question. Replacing a route constructs a new slot.
struct Partition {
    group: &'static str,
    route: crate::Route,
    validation: bool,
    anchor: Arc<TrustAnchors>,
    cache: Mutex<Option<Entry>>,
}

impl Partition {
    fn new(
        group: &'static str,
        route: crate::Route,
        validation: bool,
        anchor: Arc<TrustAnchors>,
    ) -> Self {
        Self {
            group,
            route,
            validation,
            anchor,
            cache: Mutex::new(None),
        }
    }
}

pub(super) struct Resolver {
    forwarding: bool,
    partitions: Vec<Partition>,
    calls: Arc<AtomicUsize>,
}

impl Resolve for Resolver {
    async fn resolve(
        &self,
        request: &Datagram,
        _: Ingress,
        selected: Option<ForwardRoute<'_>>,
    ) -> Option<Datagram> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let incoming = Message::from_vec(&request.encode_public().ok()?).ok()?;
        let [question] = incoming.queries.as_slice() else {
            return None;
        };
        if *question != super::query() {
            return None;
        }
        let partition = match selected {
            Some(route) if self.forwarding && route.rule.as_ref() == "lab.example.com" => {
                let [target] = route.targets.as_ref() else {
                    return None;
                };
                let endpoint: SocketAddr = target.endpoint.parse().ok()?;
                if target.transport != ForwardTransport::Udp {
                    return None;
                }
                self.partitions.iter().find(|view| {
                    view.group == route.group
                        && endpoint == SocketAddr::from((view.route.peer, 8854))
                        && view.validation == target.validate_dnssec
                })?
            }
            None if !self.forwarding => self.partitions.first()?,
            _ => return None,
        };
        let mut slot = partition.cache.lock().await;
        let now = Instant::now();
        if let Some(entry) = slot.as_ref().filter(|e| e.is_fresh(now)) {
            return encode(entry.reply(&incoming, false, now).ok()?);
        }
        let entry = resolve(
            partition.route,
            self.forwarding,
            partition.validation,
            partition.anchor.clone(),
        )
        .await
        .inspect_err(|err| eprintln!("validation worker: {err}"))
        .ok()?;
        let reply = entry.reply(&incoming, true, Instant::now()).ok()?;
        if entry.is_fresh(Instant::now()) {
            *slot = Some(entry);
        }
        encode(reply)
    }
}

fn encode(message: Message) -> Option<Datagram> {
    Datagram::decode(&message.to_vec().ok()?).ok()
}

type Engine = Dispatcher<Local, Resolver, fn(Ingress) -> bool>;

fn allowed(ingress: Ingress) -> bool {
    ingress.peer.ip() == Ipv4Addr::LOCALHOST
}

pub(super) struct Harness {
    engine: Engine,
    calls: Arc<AtomicUsize>,
    listener: SocketAddr,
}

impl Harness {
    pub fn new(
        forwarding: bool,
        validation: bool,
        anchor: Arc<TrustAnchors>,
        listener: SocketAddr,
    ) -> io::Result<Self> {
        let partitions = vec![Partition::new("validation", ROUTES[1], validation, anchor)];
        Self::configured(forwarding, partitions, listener, allowed)
    }

    pub fn views(
        anchors: [Arc<TrustAnchors>; 2],
        validation: [bool; 2],
        reverse: bool,
    ) -> io::Result<Self> {
        let partitions = (0..2)
            .map(|i| {
                let index = if reverse { 1 - i } else { i };
                Partition::new(
                    ["first", "second"][i],
                    ROUTES[index],
                    validation[i],
                    anchors[index].clone(),
                )
            })
            .collect();
        Self::configured(
            true,
            partitions,
            SocketAddr::from(([127, 0, 0, 1], 5300)),
            |ingress| ingress.peer.ip().is_loopback(),
        )
    }

    fn configured(
        forwarding: bool,
        partitions: Vec<Partition>,
        listener: SocketAddr,
        permission: fn(Ingress) -> bool,
    ) -> io::Result<Self> {
        let calls = Arc::new(AtomicUsize::new(0));
        let policy = if forwarding {
            let rule = |domain: &str, endpoint: String, validate_dnssec| {
                ForwardRule::new(
                    vec![domain.into()],
                    vec![ForwardTarget {
                        transport: ForwardTransport::Udp,
                        endpoint,
                        validate_dnssec,
                    }],
                )
                .unwrap()
            };
            let groups = partitions
                .iter()
                .map(|view| {
                    let wildcard =
                        rule("*.example.com", "127.0.0.10:8854".into(), !view.validation);
                    let exact = rule(
                        "lab.example.com",
                        format!("{}:8854", view.route.peer),
                        view.validation,
                    );
                    let rules = if view.validation {
                        vec![wildcard, exact]
                    } else {
                        vec![exact, wildcard]
                    };
                    ForwardGroup {
                        name: view.group.into(),
                        enabled: true,
                        rules,
                        upstream_files: vec![],
                    }
                })
                .collect();
            let networks = (0..partitions.len())
                .map(|i| (format!("127.0.0.{}/32", i + 1).parse().unwrap(), i))
                .collect();
            Some(ForwardingPolicy::new(networks, groups).unwrap())
        } else {
            None
        };
        let resolver = Resolver {
            forwarding,
            partitions,
            calls: calls.clone(),
        };
        let mut engine = Dispatcher::new(Local, resolver, permission, 1232)?;
        if let Some(policy) = policy {
            engine = engine.with_forwarding_policy(policy);
        }
        Ok(Self {
            engine,
            calls,
            listener,
        })
    }

    pub fn entries(&self) -> usize {
        self.calls.load(Ordering::Relaxed)
    }

    pub async fn dispatch(&self, peer: SocketAddr, payload: Vec<u8>) -> io::Result<Vec<u8>> {
        let ingress = Ingress {
            peer,
            proxy_peer: None,
            listener: self.listener,
            transport: Transport::Udp,
            deadline: tokio::time::Instant::now() + LOOKUP_BOUND,
        };
        self.engine
            .dispatch(ClientRequest::new(ingress, payload))
            .await
            .ok_or_else(|| io::Error::other("dispatcher returned no reply"))
    }

    pub async fn check_refusals(&self, request: &Message, from: SocketAddr) -> io::Result<()> {
        for (rd, permitted) in [(false, true), (true, false), (false, false)] {
            let mut denied = request.clone();
            denied.metadata.recursion_desired = rd;
            let source = if permitted {
                from
            } else {
                SocketAddr::from(([127, 0, 0, 2], from.port()))
            };
            let bytes = self
                .dispatch(source, denied.to_vec().map_err(io::Error::other)?)
                .await?;
            let reply = Message::from_vec(&bytes).map_err(io::Error::other)?;
            require(
                reply.metadata.response_code == ResponseCode::Refused && self.entries() == 0,
                "Q009 refusal entered resolver or returned wrong status",
            )?;
        }
        Ok(())
    }
}
