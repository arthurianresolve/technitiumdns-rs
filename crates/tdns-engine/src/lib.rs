//! Standard-query dispatch. Authority and recursion are separate injected paths.

pub mod blocking;
pub use tdns_cache::ecs_cache;
pub mod feeds;
mod waiters;

use std::{future::Future, io, sync::Arc};

use tdns_policy::forwarding::ForwardingPolicy;
use tdns_transport::{ClientRequest, Ingress, ListenerName, Transport};
use tdns_wire::datagram::{DNSClass, Datagram, RecordType, ResponseCode};

use crate::blocking::{AdvancedPolicy, CoreFeedPolicy, Decision, PolicyQuery};

pub use tdns_authority::{Delegation, LookupResult, valid_forwarder_name};
pub use tdns_policy::forwarding::ForwardRoute;

// Transfers and private policy types have no ordinary-query route.
fn query_type_error(
    kind: RecordType,
    transport: Transport,
    available: bool,
) -> Option<(ResponseCode, bool)> {
    let code = match kind {
        RecordType::AXFR if matches!(transport, Transport::Udp | Transport::DnsCryptUdp) => {
            return Some((ResponseCode::FormErr, false));
        }
        RecordType::AXFR | RecordType::IXFR => ResponseCode::NotImp,
        RecordType::RRSIG | RecordType::Unknown(65_281..=65_284) => ResponseCode::Refused,
        RecordType::OPT | RecordType::TSIG | RecordType::Unknown(128) => ResponseCode::FormErr,
        _ => return None,
    };
    Some((code, available))
}

fn truncate_any(kind: RecordType, transport: Transport) -> bool {
    matches!(transport, Transport::Udp | Transport::DnsCryptUdp) && kind == RecordType::ANY
}

/// Local authority boundary; misses permit recursive routing.
pub trait Lookup: Send + Sync {
    /// Return a local reply, or `None` for a miss.
    fn lookup(
        &self,
        request: &Datagram,
        ingress: Ingress,
    ) -> impl Future<Output = Option<Datagram>> + Send;

    /// A native forwarder and a local response must use the same snapshot.
    fn lookup_route(
        &self,
        request: &Datagram,
        ingress: Ingress,
        _recursion_available: bool,
    ) -> impl Future<Output = LookupResult> + Send {
        async move {
            self.lookup(request, ingress)
                .await
                .map_or(LookupResult::Miss, LookupResult::Answer)
        }
    }

    /// Identify locally served names even when the lookup has no complete answer.
    fn serves_zone(&self, _request: &Datagram, _ingress: Ingress) -> bool {
        false
    }
}

/// Resolves through the selected route or the configured default path.
pub trait Resolve: Send + Sync {
    /// No matching binding preserves the local referral. Once selected,
    /// the child work runs after blocking and cannot fall back to forwarding.
    fn delegation(
        &self,
        _request: &Datagram,
        _ingress: Ingress,
        _cut: Delegation,
    ) -> Option<impl Future<Output = Result<Option<Datagram>, SilentDrop>> + Send> {
        None::<std::future::Ready<Result<Option<Datagram>, SilentDrop>>>
    }

    /// Select only within the admitted client view. A missing named route
    /// must never fall back to another view or to the default resolver.
    fn zone_route(&self, _ingress: Ingress, _name: &str) -> Option<ForwardRoute<'_>> {
        None
    }

    /// Resolve the selected route; `None` becomes SERVFAIL through default adapters.
    fn resolve(
        &self,
        request: &Datagram,
        ingress: Ingress,
        route: Option<ForwardRoute<'_>>,
    ) -> impl Future<Output = Option<Datagram>> + Send;

    /// An admitted query with no usable answer gets SERVFAIL. An overloaded
    /// resolver can explicitly suppress a reply before postprocessing.
    fn resolve_or_drop(
        &self,
        request: &Datagram,
        ingress: Ingress,
        route: Option<ForwardRoute<'_>>,
    ) -> impl Future<Output = Result<Option<Datagram>, SilentDrop>> + Send {
        async move { Ok(self.resolve(request, ingress, route).await) }
    }

    fn resolve_outcome(
        &self,
        request: &Datagram,
        ingress: Ingress,
        route: Option<ForwardRoute<'_>>,
    ) -> impl Future<Output = ResolveOutcome> + Send {
        async move {
            match self.resolve_or_drop(request, ingress, route).await {
                Ok(Some(answer)) => ResolveOutcome::Answer(answer),
                Ok(None) => ResolveOutcome::Failure,
                Err(_) => ResolveOutcome::Drop,
            }
        }
    }
}

pub enum ResolveOutcome {
    Answer(Datagram),
    /// SERVFAIL, then reply hooks.
    Failure,
    /// No reply; skip reply hooks.
    Drop,
    /// SERVFAIL; add EDE 0 when EDNS was negotiated.
    ClientWaitTimedOut,
}

#[derive(Debug)]
pub struct SilentDrop;

impl<R: Resolve> Resolve for Option<R> {
    fn delegation(
        &self,
        request: &Datagram,
        ingress: Ingress,
        cut: Delegation,
    ) -> Option<impl Future<Output = Result<Option<Datagram>, SilentDrop>> + Send> {
        self.as_ref()?.delegation(request, ingress, cut)
    }

    fn zone_route(&self, ingress: Ingress, name: &str) -> Option<ForwardRoute<'_>> {
        self.as_ref()?.zone_route(ingress, name)
    }

    async fn resolve(
        &self,
        request: &Datagram,
        ingress: Ingress,
        route: Option<ForwardRoute<'_>>,
    ) -> Option<Datagram> {
        self.as_ref()?.resolve(request, ingress, route).await
    }
    async fn resolve_or_drop(
        &self,
        request: &Datagram,
        ingress: Ingress,
        route: Option<ForwardRoute<'_>>,
    ) -> Result<Option<Datagram>, SilentDrop> {
        match self {
            Some(resolver) => resolver.resolve_or_drop(request, ingress, route).await,
            None => Ok(None),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Control {
    Continue,
    Drop,
    Refuse,
}

type Controller = Box<dyn Fn(&Datagram, Ingress) -> Control + Send + Sync>;
type Postprocessor = Box<dyn Fn(&Datagram, Ingress, Datagram) -> Option<Datagram> + Send + Sync>;

pub struct Dispatcher<A, R, P> {
    authority: A,
    resolver: R,
    recursion_policy: P,
    has_resolver: bool,
    proxy_waiters: Option<waiters::Budget>,
    blocking: Option<Arc<CoreFeedPolicy>>,
    advanced: Option<Arc<AdvancedPolicy>>,
    forwarding: Option<ForwardingPolicy>,
    udp_limit: u16,
    controllers: Vec<Controller>,
    postprocessors: Vec<Postprocessor>,
}

impl<A, R, P> Dispatcher<A, R, P>
where
    A: Lookup,
    R: Resolve,
    P: Fn(Ingress) -> bool + Send + Sync,
{
    pub fn new(authority: A, resolver: R, recursion_policy: P, udp_limit: u16) -> io::Result<Self> {
        if udp_limit < 512 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DNS UDP payload limit must be at least 512 bytes",
            ));
        }
        Ok(Self {
            authority,
            resolver,
            recursion_policy,
            has_resolver: true,
            proxy_waiters: None,
            blocking: None,
            advanced: None,
            forwarding: None,
            udp_limit,
            controllers: Vec::new(),
            postprocessors: Vec::new(),
        })
    }

    /// Bound pending recursive requests per client asserted by a trusted proxy.
    pub fn with_proxy_waiters(mut self, limit: Option<std::num::NonZeroUsize>) -> Self {
        self.proxy_waiters = limit.map(waiters::Budget::new);
        self
    }

    /// Attach an immutable policy that can be shared by dispatcher snapshots.
    pub fn with_core_feed_policy(mut self, blocking: impl Into<Arc<CoreFeedPolicy>>) -> Self {
        self.blocking = Some(blocking.into());
        self
    }

    /// Attach an immutable policy that can be shared by dispatcher snapshots.
    pub fn with_advanced_policy(mut self, advanced: impl Into<Arc<AdvancedPolicy>>) -> Self {
        self.advanced = Some(advanced.into());
        self
    }

    pub fn with_forwarding_policy(mut self, forwarding: ForwardingPolicy) -> Self {
        self.forwarding = Some(forwarding);
        self
    }

    /// Permit local policy responses while recursive resolution is unavailable.
    pub fn without_resolver(mut self) -> Self {
        self.has_resolver = false;
        self
    }

    /// Append a pre-routing hook; first drop/refusal stops dispatch.
    pub fn add_controller(
        &mut self,
        controller: impl Fn(&Datagram, Ingress) -> Control + Send + Sync + 'static,
    ) {
        self.controllers.push(Box::new(controller));
    }

    /// Append a reply hook; `None` suppresses the reply.
    /// Decode errors, controller refusals and EDNS-version errors bypass these hooks.
    pub fn add_postprocessor(
        &mut self,
        postprocessor: impl Fn(&Datagram, Ingress, Datagram) -> Option<Datagram> + Send + Sync + 'static,
    ) {
        self.postprocessors.push(Box::new(postprocessor));
    }

    /// Return DNS payload without stream framing; `None` means no reply.
    pub async fn dispatch(&self, request: ClientRequest) -> Option<Vec<u8>> {
        let ClientRequest {
            ingress,
            payload,
            listener_name,
        } = request;
        let allowed = (self.recursion_policy)(ingress);
        let recursion_available = allowed && self.has_resolver;
        let query = match Datagram::decode(&payload) {
            Ok(query) => query,
            Err(_) => {
                tdns_transport::record_malformed_dns(ingress.transport);
                return Datagram::format_error(&payload, recursion_available)?
                    .encode_public()
                    .ok();
            }
        };
        // Never answer a response packet or process an unverified signature.
        if !query.is_request() || query.is_signed() {
            return None;
        }
        for controller in &self.controllers {
            match controller(&query, ingress) {
                Control::Continue => {}
                Control::Drop => return None,
                Control::Refuse => {
                    let refused =
                        query.reply(ResponseCode::Refused, recursion_available, self.udp_limit);
                    return self.encode(&query, refused, ingress.transport);
                }
            }
        }
        if query.edns_version().is_some_and(|version| version != 0) {
            let error = query.reply(ResponseCode::BADVERS, recursion_available, self.udp_limit);
            return self.encode(&query, error, ingress.transport);
        }

        let mut answer = self
            .route(
                &query,
                ingress,
                listener_name.as_ref(),
                allowed,
                recursion_available,
            )
            .await?;
        for postprocess in &self.postprocessors {
            answer = postprocess(&query, ingress, answer)?;
        }
        self.encode(&query, answer, ingress.transport)
    }

    async fn route(
        &self,
        query: &Datagram,
        ingress: Ingress,
        listener_name: Option<&ListenerName>,
        allowed: bool,
        recursion_available: bool,
    ) -> Option<Datagram> {
        let error = |code| Some(query.reply(code, recursion_available, self.udp_limit));
        if !query.is_standard_query() {
            return error(ResponseCode::NotImp);
        }
        let Some((name, class, kind)) = query.single_question() else {
            return error(ResponseCode::FormErr);
        };
        if class != DNSClass::IN {
            return error(ResponseCode::Refused);
        }
        if let Some((code, available)) =
            query_type_error(kind, ingress.transport, recursion_available)
        {
            return Some(query.reply(code, available, self.udp_limit));
        }
        let any_udp = truncate_any(kind, ingress.transport);
        let local_reply = |mut local: Datagram, available| {
            if any_udp {
                return query.truncated_reply(
                    local.response_code(),
                    local.is_authoritative(),
                    available,
                    self.udp_limit,
                );
            }
            local.set_recursion_available(available);
            local.reconcile_edns(query, self.udp_limit);
            local
        };
        let select_policy = |special| {
            self.forwarding.as_ref().and_then(|policy| {
                let labels: Vec<_> = name.iter().collect();
                policy.select(ingress.peer.ip().to_canonical(), &labels, || {
                    special || self.authority.serves_zone(query, ingress)
                })
            })
        };
        let decision = self
            .authority
            .lookup_route(query, ingress, recursion_available)
            .await;
        // A native FWD is selected before application rules. For built-in
        // special names only an explicit application rule wins over local data.
        let mut child = None;
        let (native, special_route) = match decision {
            LookupResult::Answer(local) => return Some(local_reply(local, recursion_available)),
            LookupResult::Referral(local, cut) => {
                let available = query.recursion_desired() && recursion_available;
                if !available || any_udp {
                    return Some(local_reply(local, available));
                }
                child = self.resolver.delegation(query, ingress, *cut);
                if child.is_none() {
                    return Some(local_reply(local, available));
                }
                (None, None)
            }
            LookupResult::Special(local) => match select_policy(true) {
                None => return Some(local_reply(local, recursion_available)),
                Some(route) => (None, Some(route)),
            },
            LookupResult::Forward(target) => (Some(target), None),
            LookupResult::Miss => (None, None),
        };
        if !query.recursion_desired() || !allowed {
            return error(ResponseCode::Refused);
        }
        if any_udp {
            return Some(query.truncated_reply(
                ResponseCode::NoError,
                false,
                recursion_available,
                self.udp_limit,
            ));
        }
        let check_cnames = if self.blocking.is_some() || self.advanced.is_some() {
            match self.blocking_decision(
                query,
                kind,
                ingress,
                listener_name,
                recursion_available,
                None,
            ) {
                Decision::Block(reply) => return Some(reply),
                Decision::Allow => false,
                Decision::Pass => true,
            }
        } else {
            false
        };
        if !self.has_resolver {
            return error(ResponseCode::Refused);
        }
        let _permit = match (&self.proxy_waiters, ingress.proxy_peer) {
            (Some(budget), Some(_)) => Some(budget.enter(ingress.peer.ip())?),
            _ => None,
        };
        let outcome = if let Some(work) = child {
            match work.await {
                Ok(Some(reply)) => ResolveOutcome::Answer(reply),
                Ok(None) => ResolveOutcome::Failure,
                Err(_) => ResolveOutcome::Drop,
            }
        } else {
            let route = if let Some(target) = native {
                let Some(route) = self.resolver.zone_route(ingress, &target) else {
                    return error(ResponseCode::ServFail);
                };
                Some(route)
            } else {
                special_route.or_else(|| select_policy(false))
            };
            self.resolver.resolve_outcome(query, ingress, route).await
        };
        let resolved = match outcome {
            ResolveOutcome::Answer(reply) => reply,
            ResolveOutcome::Failure => return error(ResponseCode::ServFail),
            ResolveOutcome::Drop => return None,
            ResolveOutcome::ClientWaitTimedOut => {
                return Some(query.reply_with_ede(
                    ResponseCode::ServFail,
                    recursion_available,
                    self.udp_limit,
                    0,
                    "Waiting for resolver. Please try again.",
                ));
            }
        };
        if check_cnames && resolved.is_answer_to(query) && !resolved.is_signed() {
            for (index, target) in resolved.cname_targets().enumerate() {
                let Some(target_query) = query.cname_policy_query(target, self.udp_limit) else {
                    continue;
                };
                match self.blocking_decision(
                    &target_query,
                    kind,
                    ingress,
                    listener_name,
                    true,
                    None,
                ) {
                    Decision::Pass => {}
                    Decision::Allow => break,
                    Decision::Block(blocked) => {
                        return Some(query.cname_block_reply(
                            &resolved,
                            index + 1,
                            blocked,
                            self.udp_limit,
                        ));
                    }
                }
            }
        }
        Some(resolved)
    }

    fn blocking_decision(
        &self,
        query: &Datagram,
        kind: RecordType,
        ingress: Ingress,
        listener_name: Option<&ListenerName>,
        recursion_available: bool,
        mut trace: Option<&mut blocking::Trace>,
    ) -> Decision {
        let name = query.feed_name().map(|mut name| {
            name.make_ascii_lowercase();
            name
        });
        let name = name.as_deref();
        let core = match (&self.blocking, name) {
            (Some(policy), Some(name)) => policy.decide(
                query,
                name,
                kind,
                recursion_available,
                self.udp_limit,
                trace.as_deref_mut(),
            ),
            _ => Decision::Pass,
        };
        if matches!(core, Decision::Allow) {
            return Decision::Allow;
        }
        // Preserve the core match until the same precedence decision selects
        // both the response and its explanation. Never re-read a live feed.
        let core_match = trace.as_deref_mut().and_then(|trace| trace.matched.take());
        let advanced = self.advanced.as_ref().map_or(Decision::Pass, |policy| {
            let input = PolicyQuery {
                name,
                kind,
                ingress,
                listener_name,
            };
            policy.decide(
                query,
                input,
                recursion_available,
                self.udp_limit,
                trace.as_deref_mut(),
            )
        });
        match (core, advanced) {
            (_, Decision::Allow) => Decision::Allow,
            (block @ Decision::Block(_), _) => {
                if let Some(trace) = trace {
                    trace.matched = core_match;
                }
                block
            }
            (_, advanced) => advanced,
        }
    }

    fn encode(
        &self,
        query: &Datagram,
        mut answer: Datagram,
        transport: Transport,
    ) -> Option<Vec<u8>> {
        if !answer.is_answer_to(query) {
            return None;
        }
        answer.reconcile_edns(query, self.udp_limit);
        match transport {
            Transport::Udp | Transport::DnsCryptUdp => {
                answer.encode_public_udp(query, self.udp_limit)
            }
            Transport::Tcp
            | Transport::DnsCryptTcp
            | Transport::Dot
            | Transport::Doh2
            | Transport::Doh3
            | Transport::Doq => answer.encode_public(),
        }
        .ok()
    }
}
