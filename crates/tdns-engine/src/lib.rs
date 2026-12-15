//! Standard-query dispatch. Authority and recursion are separate injected paths.

pub mod blocking;
pub mod feeds;

use std::{future::Future, io};

use tdns_transport::{ClientRequest, Ingress, Transport};
use tdns_wire::datagram::{DNSClass, Datagram, RecordType, ResponseCode};

use crate::blocking::CoreFeedPolicy;

pub trait Lookup: Send + Sync {
    fn lookup(
        &self,
        request: &Datagram,
        ingress: Ingress,
    ) -> impl Future<Output = Option<Datagram>> + Send;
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
    blocking: Option<CoreFeedPolicy>,
    udp_limit: u16,
    controllers: Vec<Controller>,
    postprocessors: Vec<Postprocessor>,
}

impl<A, R, P> Dispatcher<A, R, P>
where
    A: Lookup,
    R: Lookup,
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
            blocking: None,
            udp_limit,
            controllers: Vec::new(),
            postprocessors: Vec::new(),
        })
    }

    pub fn with_core_feed_policy(mut self, blocking: CoreFeedPolicy) -> Self {
        self.blocking = Some(blocking);
        self
    }

    /// Permit local policy responses while recursive resolution is unavailable.
    pub fn without_resolver(mut self) -> Self {
        self.has_resolver = false;
        self
    }

    pub fn add_controller(
        &mut self,
        controller: impl Fn(&Datagram, Ingress) -> Control + Send + Sync + 'static,
    ) {
        self.controllers.push(Box::new(controller));
    }

    pub fn add_postprocessor(
        &mut self,
        postprocessor: impl Fn(&Datagram, Ingress, Datagram) -> Option<Datagram> + Send + Sync + 'static,
    ) {
        self.postprocessors.push(Box::new(postprocessor));
    }

    pub async fn dispatch(&self, request: ClientRequest) -> Option<Vec<u8>> {
        let ClientRequest {
            ingress, payload, ..
        } = request;
        let allowed = (self.recursion_policy)(ingress);
        let recursion_available = allowed && self.has_resolver;
        let query = match Datagram::decode(&payload) {
            Ok(query) => query,
            Err(_) => {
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
            .route(&query, ingress, allowed, recursion_available)
            .await;
        for postprocess in &self.postprocessors {
            answer = postprocess(&query, ingress, answer)?;
        }
        self.encode(&query, answer, ingress.transport)
    }

    async fn route(
        &self,
        query: &Datagram,
        ingress: Ingress,
        allowed: bool,
        recursion_available: bool,
    ) -> Datagram {
        let error = |code| query.reply(code, recursion_available, self.udp_limit);
        if !query.is_standard_query() {
            return error(ResponseCode::NotImp);
        }
        let Some((_, class, kind)) = query.single_question() else {
            return error(ResponseCode::FormErr);
        };
        if class != DNSClass::IN {
            return error(ResponseCode::Refused);
        }
        // Transfers and private policy types have no ordinary-query route.
        match kind {
            RecordType::AXFR if ingress.transport == Transport::Udp => {
                return query.reply(ResponseCode::FormErr, false, self.udp_limit);
            }
            RecordType::AXFR | RecordType::IXFR => return error(ResponseCode::NotImp),
            RecordType::RRSIG | RecordType::Unknown(65_281..=65_284) => {
                return error(ResponseCode::Refused);
            }
            RecordType::OPT | RecordType::TSIG | RecordType::Unknown(128) => {
                return error(ResponseCode::FormErr);
            }
            _ => {}
        }
        let any_udp = ingress.transport == Transport::Udp && kind == RecordType::ANY;
        if let Some(local) = self.authority.lookup(query, ingress).await {
            if any_udp {
                return query.truncated_reply(
                    local.response_code(),
                    true,
                    recursion_available,
                    self.udp_limit,
                );
            }
            return local;
        }
        if !query.recursion_desired() || !allowed {
            return error(ResponseCode::Refused);
        }
        if any_udp {
            return query.truncated_reply(
                ResponseCode::NoError,
                false,
                recursion_available,
                self.udp_limit,
            );
        }
        if let Some(reply) = self
            .blocking
            .as_ref()
            .and_then(|policy| policy.reply(query, recursion_available, self.udp_limit))
        {
            return reply;
        }
        if !self.has_resolver {
            return error(ResponseCode::Refused);
        }
        self.resolver
            .lookup(query, ingress)
            .await
            .unwrap_or_else(|| error(ResponseCode::ServFail))
    }

    fn encode(&self, query: &Datagram, answer: Datagram, transport: Transport) -> Option<Vec<u8>> {
        if !answer.is_answer_to(query) {
            return None;
        }
        match transport {
            Transport::Udp => answer.encode_public_udp(query, self.udp_limit),
            Transport::Tcp
            | Transport::Dot
            | Transport::Doh2
            | Transport::Doh3
            | Transport::Doq => answer.encode_public(),
        }
        .ok()
    }
}
