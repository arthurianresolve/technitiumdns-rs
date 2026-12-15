//! Standard-query dispatch. Authority and recursion are separate injected paths.

pub mod feeds;

use std::{future::Future, io};

use tdns_transport::{ClientRequest, Ingress, Transport};
use tdns_wire::datagram::{DNSClass, Datagram, RecordType, ResponseCode};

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
            udp_limit,
            controllers: Vec::new(),
            postprocessors: Vec::new(),
        })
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
        let ClientRequest { ingress, payload } = request;
        let allowed = (self.recursion_policy)(ingress);
        let query = match Datagram::decode(&payload) {
            Ok(query) => query,
            Err(_) => {
                return Datagram::format_error(&payload, allowed)?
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
                    let refused = query.reply(ResponseCode::Refused, allowed, self.udp_limit);
                    return self.encode(&query, refused, ingress.transport);
                }
            }
        }
        if query.edns_version().is_some_and(|version| version != 0) {
            let error = query.reply(ResponseCode::BADVERS, allowed, self.udp_limit);
            return self.encode(&query, error, ingress.transport);
        }

        let mut answer = self.route(&query, ingress, allowed).await;
        for postprocess in &self.postprocessors {
            answer = postprocess(&query, ingress, answer)?;
        }
        self.encode(&query, answer, ingress.transport)
    }

    async fn route(&self, query: &Datagram, ingress: Ingress, allowed: bool) -> Datagram {
        let error = |code| query.reply(code, allowed, self.udp_limit);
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
                return query.truncated_reply(local.response_code(), true, allowed, self.udp_limit);
            }
            return local;
        }
        if !query.recursion_desired() || !allowed {
            return error(ResponseCode::Refused);
        }
        if any_udp {
            return query.truncated_reply(ResponseCode::NoError, false, allowed, self.udp_limit);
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
