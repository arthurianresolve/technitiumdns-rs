use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use hickory_resolver::net::NetError;
use hickory_resolver::proto::{
    op::{Edns, Message, Query, ResponseCode},
    rr::{Name, RData, Record, RecordType, rdata::A},
};
use hickory_resolver::{ResolverBuilder, config::ConnectionConfig};
use http::{Method, Request, StatusCode, header};
use rustls::{
    CertificateError, ClientConfig, Error as TlsError, RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName},
};
use serde::Serialize;
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tokio_rustls::{TlsConnector, client::TlsStream};

use crate::adapter::{BoundProvider, forwarder};
use crate::encrypted_peer::{
    self, DNS_MIME, HOST, Observation, PATH, ReplyGate, Responder, SECOND_QUESTION, Trace,
    Transport,
};
use crate::{
    Adapter, Backend, FIRST_ANSWER, LOOKUP_BOUND, QUESTION, QUIET_WINDOW, ROUTES, Route,
    SECOND_ANSWER, require,
};

const WRONG_HOST: &str = "unrelated.lab.example.com";
const HICKORY_RETRIES: usize = 1;

#[derive(Serialize)]
pub struct Report {
    case: &'static str,
    udp_observer_control: bool,
    results: Vec<Trial>,
}

#[derive(Serialize)]
struct Trial {
    backend: Backend,
    transport: Transport,
    queries: Vec<Observation>,
    answers: [Ipv4Addr; 3],
    warm_peer_requests: usize,
    accepted_connections: usize,
    two_cold_queries_reused_connection: bool,
    wrong_source_control_rejected: bool,
    wrong_transport_control_rejected: bool,
    untrusted: Rejection,
    wrong_name: Rejection,
}

#[derive(Serialize)]
struct Rejection {
    client_error: &'static str,
    peer_handshakes: Vec<&'static str>,
    dns_requests: usize,
    udp_requests: usize,
}

#[derive(Serialize)]
pub struct CancellationReport {
    case: &'static str,
    trials: Vec<CancellationTrial>,
}

#[derive(Serialize)]
pub struct ReuseReport {
    case: &'static str,
    trials: Vec<ReuseTrial>,
}

#[derive(Serialize)]
struct ReuseTrial {
    backend: Backend,
    transport: Transport,
    held_requests_at_expiry: usize,
    requests_after_expiry: usize,
    followup_answer: Option<Ipv4Addr>,
    followup_error: Option<&'static str>,
    followup_peer_requests: usize,
    accepted_connections: usize,
    same_observed_connection: bool,
    late_replies_rejected: usize,
    queries: Vec<Observation>,
}

#[derive(Serialize)]
struct CancellationTrial {
    backend: Backend,
    transport: Transport,
    caller_expired: bool,
    held_requests_at_expiry: usize,
    requests_after_expiry: usize,
    fresh_answer: Ipv4Addr,
    fresh_requests: usize,
    accepted_connections: usize,
    cancelled_replies: usize,
    queries: Vec<Observation>,
}

pub(crate) struct Fixture {
    tcp: TcpListener,
    udp: UdpSocket,
    certificate: CertificateDer<'static>,
    server_tls: ServerConfig,
    pub(crate) route: Route,
    pub(crate) address: SocketAddr,
}

impl Fixture {
    pub(crate) async fn new() -> io::Result<Self> {
        let route = ROUTES[1];
        let port = if cfg!(test) { 0 } else { 8853 };
        let tcp = TcpListener::bind(SocketAddr::new(route.peer.into(), port)).await?;
        let address = tcp.local_addr()?;
        let cert =
            rcgen::generate_simple_self_signed(vec![HOST.to_owned()]).map_err(io::Error::other)?;
        let certificate = cert.cert.der().clone();
        let key =
            PrivateKeyDer::try_from(cert.signing_key.serialize_der()).map_err(io::Error::other)?;
        let server_tls = ServerConfig::builder_with_provider(crypto())
            .with_safe_default_protocol_versions()
            .map_err(io::Error::other)?
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone()], key)
            .map_err(io::Error::other)?;
        Ok(Self {
            tcp,
            udp: UdpSocket::bind(address).await?,
            certificate,
            server_tls,
            route,
            address,
        })
    }

    fn client(
        &self,
        backend: Backend,
        transport: Transport,
        name: &'static str,
        trusted: bool,
    ) -> io::Result<Client> {
        match backend {
            Backend::Hickory => {
                let resolver = self
                    .forwarder(transport, name, trusted)?
                    .build()
                    .map_err(io::Error::other)?;
                Ok(Client::Hickory(Adapter::HickoryForward(Box::new(resolver))))
            }
            Backend::Mock => Ok(Client::Mock(self.mock(transport, name, trusted)?)),
        }
    }

    pub(crate) fn mock(
        &self,
        transport: Transport,
        name: &'static str,
        trusted: bool,
    ) -> io::Result<Mock> {
        Ok(Mock {
            transport,
            source: self.route.source,
            address: self.address,
            name,
            tls: TlsConnector::from(Arc::new(self.tls_config(transport, trusted)?)),
            connection: None,
            drivers: JoinSet::new(),
            cached: None,
        })
    }

    pub(crate) fn forwarder(
        &self,
        transport: Transport,
        name: &'static str,
        trusted: bool,
    ) -> io::Result<ResolverBuilder<BoundProvider>> {
        let mut connection = match transport {
            Transport::Dot => ConnectionConfig::tls(name.into()),
            Transport::Doh2 => ConnectionConfig::https(name.into(), Some(PATH.into())),
        };
        connection.port = self.address.port();
        let mut builder = forwarder(self.route, connection)?;
        builder.options_mut().attempts = HICKORY_RETRIES;
        Ok(builder.with_tls_config(self.tls_config(transport, trusted)?))
    }

    fn tls_config(&self, transport: Transport, trusted: bool) -> io::Result<ClientConfig> {
        let mut roots = RootCertStore::empty();
        if trusted {
            roots
                .add(self.certificate.clone())
                .map_err(io::Error::other)?;
        }
        let mut tls = ClientConfig::builder_with_provider(crypto())
            .with_safe_default_protocol_versions()
            .map_err(io::Error::other)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![transport.alpn()];
        Ok(tls)
    }

    async fn observe<T>(
        &self,
        transport: Transport,
        probe: impl Future<Output = io::Result<T>>,
    ) -> io::Result<(T, Trace)> {
        self.observe_with(transport, Arc::new(encrypted_peer::address_reply), probe)
            .await
    }

    pub(crate) async fn observe_with<T>(
        &self,
        transport: Transport,
        respond: Responder,
        probe: impl Future<Output = io::Result<T>>,
    ) -> io::Result<(T, Trace)> {
        self.observe_with_gate(transport, respond, None, probe)
            .await
    }

    async fn observe_with_gate<T>(
        &self,
        transport: Transport,
        respond: Responder,
        gate: Option<Arc<ReplyGate>>,
        probe: impl Future<Output = io::Result<T>>,
    ) -> io::Result<(T, Trace)> {
        let trace = Arc::new(Mutex::new(Trace::default()));
        let mut tls = self.server_tls.clone();
        tls.alpn_protocols = vec![transport.alpn()];
        let mut unexpected = [0; 4096];
        let result = tokio::select! {
            biased;
            packet = self.udp.recv_from(&mut unexpected) => {
                packet?;
                return Err(io::Error::other("encrypted forwarder sent plain DNS"));
            }
            result = encrypted_peer::serve_with_gate(&self.tcp, tls, transport, &trace, respond, false, gate) => {
                result?;
                return Err(io::Error::other("encrypted peer ended before the probe"));
            }
            result = timeout(LOOKUP_BOUND, async {
                let result = probe.await?;
                sleep(QUIET_WINDOW).await;
                Ok::<_, io::Error>(result)
            }) => result??,
        };
        let observed = std::mem::take(&mut *trace.lock().unwrap());
        Ok((result, observed))
    }
}

pub async fn run_cancellation() -> io::Result<CancellationReport> {
    let fixture = Fixture::new().await?;
    let mut trials = Vec::new();
    for backend in [Backend::Hickory, Backend::Mock] {
        for transport in [Transport::Dot, Transport::Doh2] {
            trials.push(
                cancellation_trial(&fixture, backend, transport)
                    .await
                    .map_err(|error| {
                        io::Error::other(format!("{backend:?} {transport:?} cancellation: {error}"))
                    })?,
            );
        }
    }
    Ok(CancellationReport {
        case: "S05-SHARING-002",
        trials,
    })
}

pub async fn run_reuse() -> io::Result<ReuseReport> {
    let fixture = Fixture::new().await?;
    let mut trials = Vec::new();
    for backend in [Backend::Hickory, Backend::Mock] {
        for transport in [Transport::Dot, Transport::Doh2] {
            trials.push(
                reuse_trial(&fixture, backend, transport)
                    .await
                    .map_err(|error| {
                        io::Error::other(format!("{backend:?} {transport:?} reuse: {error}"))
                    })?,
            );
        }
    }
    Ok(ReuseReport {
        case: "S05-SHARING-002",
        trials,
    })
}

fn changing_answer() -> (Responder, Arc<AtomicBool>) {
    let fresh_phase = Arc::new(AtomicBool::new(false));
    let phase = Arc::clone(&fresh_phase);
    let respond: Responder = Arc::new(move |wire, question| {
        require(
            question.name().to_ascii() == QUESTION && question.query_type() == RecordType::A,
            "cancellation peer received an unexpected question",
        )?;
        let address = if phase.load(Ordering::SeqCst) {
            SECOND_ANSWER
        } else {
            FIRST_ANSWER
        };
        let mut reply = encrypted_peer::response(wire, question);
        reply.add_answer(Record::from_rdata(
            question.name().clone(),
            60,
            RData::A(A(address)),
        ));
        Ok(reply)
    });
    (respond, fresh_phase)
}

async fn cancellation_trial(
    fixture: &Fixture,
    backend: Backend,
    transport: Transport,
) -> io::Result<CancellationTrial> {
    let (gate, mut held, release) = ReplyGate::new();
    let (respond, fresh_phase) = changing_answer();
    let ((held_at_expiry, after_expiry, fresh_answer), trace) = fixture
        .observe_with_gate(transport, respond, Some(gate), async {
            let mut client = fixture.client(backend, transport, HOST, true)?;
            let mut first = Box::pin(client.lookup(query(QUESTION)));
            tokio::select! {
                result = &mut first => {
                    return Err(io::Error::other(format!("held lookup completed before release: {result:?}")));
                }
                changed = held.changed() => changed.map_err(io::Error::other)?,
            }
            require(*held.borrow() > 0, "cancellation gate did not hold a peer reply")?;
            let expired = timeout(crate::CALLER_DEADLINE, &mut first).await.is_err();
            require(expired, "held encrypted lookup did not reach its caller deadline")?;
            drop(first);
            drop(client);
            let held_at_expiry = *held.borrow();
            sleep(QUIET_WINDOW).await;
            let after_expiry = *held.borrow() - held_at_expiry;
            fresh_phase.store(true, Ordering::SeqCst);
            release.send(true).map_err(io::Error::other)?;
            let mut fresh = fixture.client(backend, transport, HOST, true)?;
            let answer = fresh
                .lookup(query(QUESTION))
                .await
                .map_err(|error| io::Error::other(format!("fresh lookup: {error}")))?;
            Ok((held_at_expiry, after_expiry, answer))
        })
        .await?;
    require(
        fresh_answer == SECOND_ANSWER
            && trace.handshake_failures.is_empty()
            && trace.queries.len() > held_at_expiry
            && trace.queries.iter().all(|row| {
                row.source == fixture.route.source
                    && row.listener == fixture.address
                    && row.transport == transport
                    && row.question == QUESTION
            }),
        "encrypted cancellation did not recover on the attributed peer",
    )?;
    Ok(CancellationTrial {
        backend,
        transport,
        caller_expired: true,
        held_requests_at_expiry: held_at_expiry,
        requests_after_expiry: after_expiry,
        fresh_answer,
        fresh_requests: trace.queries.len() - held_at_expiry - after_expiry,
        accepted_connections: trace.accepted.len(),
        cancelled_replies: trace.cancelled_replies,
        queries: trace.queries,
    })
}

async fn reuse_trial(
    fixture: &Fixture,
    backend: Backend,
    transport: Transport,
) -> io::Result<ReuseTrial> {
    let (gate, mut held, release) = ReplyGate::new();
    let (respond, fresh_phase) = changing_answer();
    let ((held_at_expiry, after_expiry, answer, error), trace) = fixture
        .observe_with_gate(transport, respond, Some(gate), async {
            let mut client = fixture.client(backend, transport, HOST, true)?;
            let mut first = Box::pin(client.lookup(query(QUESTION)));
            tokio::select! {
                result = &mut first => {
                    return Err(io::Error::other(format!("held lookup completed before release: {result:?}")));
                }
                changed = held.changed() => changed.map_err(io::Error::other)?,
            }
            require(*held.borrow() > 0, "reuse gate did not hold a peer reply")?;
            require(
                timeout(crate::CALLER_DEADLINE, &mut first).await.is_err(),
                "held encrypted lookup did not reach its caller deadline",
            )?;
            drop(first);
            let held_at_expiry = *held.borrow();
            sleep(QUIET_WINDOW).await;
            let after_expiry = *held.borrow() - held_at_expiry;
            fresh_phase.store(true, Ordering::SeqCst);
            release.send(true).map_err(io::Error::other)?;
            sleep(QUIET_WINDOW).await;
            let (answer, error) = match timeout(crate::CALLER_DEADLINE, client.lookup(query(QUESTION))).await {
                Ok(Ok(address)) => (Some(address), None),
                Ok(Err(error)) if error.to_string() == "mock DNS response did not match its query" =>
                    (None, Some("transaction_mismatch")),
                Ok(Err(error)) => return Err(io::Error::other(format!("same-client followup: {error:?}"))),
                Err(_) => (None, Some("deadline")),
            };
            Ok((held_at_expiry, after_expiry, answer, error))
        })
        .await?;
    require(
        held_at_expiry > 0
            && after_expiry == 0
            && trace.handshake_failures.is_empty()
            && trace.queries.len() >= held_at_expiry
            && trace.queries.iter().all(|row| {
                row.source == fixture.route.source
                    && row.listener == fixture.address
                    && row.transport == transport
                    && row.question == QUESTION
            }),
        "same-client cancellation missed the configured encrypted peer",
    )?;
    let followup_peer_requests = trace.queries.len() - held_at_expiry - after_expiry;
    let same_observed_connection = followup_peer_requests > 0
        && trace.queries[held_at_expiry..]
            .iter()
            .all(|row| row.connection == trace.queries[0].connection);
    require(
        answer == Some(SECOND_ANSWER)
            && error.is_none()
            && held_at_expiry == 1
            && followup_peer_requests == 1
            && same_observed_connection
                == !matches!((backend, transport), (Backend::Mock, Transport::Dot))
            && trace.accepted.len()
                == if matches!((backend, transport), (Backend::Mock, Transport::Dot)) {
                    2
                } else {
                    1
                },
        "same-client encrypted lookup did not recover from the late reply",
    )?;
    Ok(ReuseTrial {
        backend,
        transport,
        held_requests_at_expiry: held_at_expiry,
        requests_after_expiry: after_expiry,
        followup_answer: answer,
        followup_error: error,
        followup_peer_requests,
        accepted_connections: trace.accepted.len(),
        same_observed_connection,
        late_replies_rejected: trace.cancelled_replies,
        queries: trace.queries,
    })
}

pub async fn run() -> io::Result<Report> {
    let fixture = Fixture::new().await?;
    let sender = UdpSocket::bind((fixture.route.source, 0)).await?;
    let mut control = Message::query();
    control.add_query(query(QUESTION));
    let packet = control.to_vec().map_err(io::Error::other)?;
    sender.send_to(&packet, fixture.address).await?;
    let mut buf = [0; 4096];
    let (length, source) = timeout(LOOKUP_BOUND, fixture.udp.recv_from(&mut buf)).await??;
    require(
        source == sender.local_addr()? && buf[..length] == packet,
        "UDP fallback observer missed its control packet",
    )?;
    let mut results = Vec::new();
    for backend in [Backend::Hickory, Backend::Mock] {
        for transport in [Transport::Dot, Transport::Doh2] {
            results.push(trial(&fixture, backend, transport).await.map_err(|error| {
                io::Error::other(format!("{backend:?} {transport:?}: {error}"))
            })?);
        }
    }
    Ok(Report {
        case: "S05-FORWARD-002",
        udp_observer_control: true,
        results,
    })
}

async fn trial(fixture: &Fixture, backend: Backend, transport: Transport) -> io::Result<Trial> {
    let mut client = fixture.client(backend, transport, HOST, true)?;
    let probe = async {
        let question = query(QUESTION);
        Ok([
            client.lookup(question.clone()).await?,
            client.lookup(question).await?,
            client.lookup(query(SECOND_QUESTION)).await?,
        ])
    };
    let (answers, mut observed) = fixture.observe(transport, probe).await?;
    require(
        answers == [FIRST_ANSWER, FIRST_ANSWER, SECOND_ANSWER],
        "encrypted answers differ from the fixture",
    )?;
    let sni = if matches!((backend, transport), (Backend::Hickory, Transport::Dot)) {
        None
    } else {
        Some(HOST)
    };
    verify_peer(fixture, transport, sni, &observed.queries)?;
    require(
        observed.handshake_failures.is_empty()
            && observed.accepted.len() == 1
            && observed
                .queries
                .iter()
                .all(|row| row.connection == observed.accepted[0]),
        "cold lookups did not share the observed encrypted connection",
    )?;
    let source = observed.queries[0].source;
    observed.queries[0].source = ROUTES[0].source.into();
    let rejected = verify_peer(fixture, transport, sni, &observed.queries).is_err();
    observed.queries[0].source = source;
    require(
        rejected,
        "the wrong-source observation passed with the same answer",
    )?;
    observed.queries[0].transport = match transport {
        Transport::Dot => Transport::Doh2,
        Transport::Doh2 => Transport::Dot,
    };
    let rejected = verify_peer(fixture, transport, sni, &observed.queries).is_err();
    observed.queries[0].transport = transport;
    require(
        rejected,
        "the wrong-transport observation passed with the same answer",
    )?;

    let untrusted = rejection(fixture, backend, transport, HOST, false, "unknown_ca").await?;
    let wrong_name = rejection(
        fixture,
        backend,
        transport,
        WRONG_HOST,
        true,
        "bad_certificate",
    )
    .await?;
    Ok(Trial {
        backend,
        transport,
        queries: observed.queries,
        answers,
        warm_peer_requests: 0,
        accepted_connections: observed.accepted.len(),
        two_cold_queries_reused_connection: true,
        wrong_source_control_rejected: true,
        wrong_transport_control_rejected: true,
        untrusted,
        wrong_name,
    })
}

async fn rejection(
    fixture: &Fixture,
    backend: Backend,
    transport: Transport,
    name: &'static str,
    trusted: bool,
    alert: &'static str,
) -> io::Result<Rejection> {
    let mut client = fixture.client(backend, transport, name, trusted)?;
    let (client_error, observed) = fixture
        .observe(transport, async {
            let Err(error) = client.lookup(query(QUESTION)).await else {
                return Err(io::Error::other(
                    "certificate control unexpectedly returned an answer",
                ));
            };
            classify_certificate(&error).ok_or_else(|| {
                io::Error::other(format!("unexpected certificate control error: {error:?}"))
            })
        })
        .await?;
    let client_reason = if trusted {
        "hostname_mismatch"
    } else {
        "unknown_issuer"
    };
    let attempts = match backend {
        Backend::Hickory => HICKORY_RETRIES + 1,
        Backend::Mock => 1,
    };
    if client_error != client_reason
        || !observed.queries.is_empty()
        || observed.handshake_failures.len() != attempts
        || !observed
            .handshake_failures
            .iter()
            .all(|failure| *failure == alert || *failure == "handshake_eof")
        || observed.accepted.len() != attempts
        || !observed
            .accepted
            .iter()
            .all(|connection| connection.source.ip() == fixture.route.source)
    {
        return Err(io::Error::other(format!(
            "{name} certificate control expected {client_reason}/{alert}, observed {client_error}/{:?}, {} connects, {} queries",
            observed.handshake_failures,
            observed.accepted.len(),
            observed.queries.len()
        )));
    }
    Ok(Rejection {
        client_error,
        peer_handshakes: observed.handshake_failures,
        dns_requests: 0,
        udp_requests: 0,
    })
}

fn classify_certificate(error: &io::Error) -> Option<&'static str> {
    let mut inner = error.get_ref()?;
    if let Some(NetError::Io(error)) = inner.downcast_ref::<NetError>() {
        inner = error.get_ref()?;
    }
    match inner.downcast_ref::<TlsError>()? {
        TlsError::InvalidCertificate(CertificateError::UnknownIssuer) => Some("unknown_issuer"),
        TlsError::InvalidCertificate(
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
        ) => Some("hostname_mismatch"),
        _ => None,
    }
}

fn verify_peer(
    fixture: &Fixture,
    transport: Transport,
    sni: Option<&str>,
    queries: &[Observation],
) -> io::Result<()> {
    require(
        queries
            .iter()
            .map(|row| row.question.as_str())
            .eq([QUESTION, SECOND_QUESTION]),
        "expected two cold questions and zero requests for the warm lookup",
    )?;
    let alpn = transport.alpn();
    for row in queries {
        if row.source != fixture.route.source
            || row.listener != fixture.address
            || row.transport != transport
            || row.sni.as_deref() != sni
            || row.alpn.as_deref().map(str::as_bytes) != Some(alpn.as_slice())
        {
            return Err(io::Error::other(format!(
                "encrypted peer observation differs: {row:?}"
            )));
        }
    }
    Ok(())
}

fn query(name: &str) -> Query {
    Query::query(Name::from_ascii(name).unwrap(), RecordType::A)
}

fn crypto() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

enum Client {
    Hickory(Adapter),
    Mock(Mock),
}

impl Client {
    async fn lookup(&mut self, query: Query) -> io::Result<Ipv4Addr> {
        match self {
            Self::Hickory(adapter) => adapter.lookup(query).await,
            Self::Mock(mock) => mock.lookup(query).await,
        }
    }
}

enum Connection {
    Dot(Box<TlsStream<TcpStream>>),
    Doh2(h2::client::SendRequest<Bytes>),
}

struct ExchangeGuard<'a> {
    connection: &'a mut Option<Connection>,
    complete: bool,
}

impl Drop for ExchangeGuard<'_> {
    fn drop(&mut self) {
        // A canceled DoT read can leave its reply queued on this byte stream.
        if !self.complete && matches!(self.connection.as_ref(), Some(Connection::Dot(_))) {
            *self.connection = None;
        }
    }
}

pub(crate) struct Mock {
    transport: Transport,
    source: Ipv4Addr,
    address: SocketAddr,
    name: &'static str,
    tls: TlsConnector,
    connection: Option<Connection>,
    drivers: JoinSet<Result<(), h2::Error>>,
    cached: Option<(Query, Ipv4Addr)>,
}

impl Mock {
    async fn open(&mut self) -> io::Result<()> {
        let socket = TcpSocket::new_v4()?;
        socket.bind((self.source, 0).into())?;
        let server = ServerName::try_from(self.name).map_err(io::Error::other)?;
        let tls = self
            .tls
            .connect(server, socket.connect(self.address).await?)
            .await?;
        self.connection = Some(match self.transport {
            Transport::Dot => Connection::Dot(Box::new(tls)),
            Transport::Doh2 => {
                let (sender, driver) =
                    h2::client::handshake(tls).await.map_err(io::Error::other)?;
                self.drivers.spawn(driver);
                Connection::Doh2(sender)
            }
        });
        Ok(())
    }

    async fn lookup(&mut self, question: Query) -> io::Result<Ipv4Addr> {
        if let Some((original, answer)) = &self.cached
            && question == *original
        {
            return Ok(*answer);
        }
        let reply = self.exchange(question.clone(), Some(false)).await?;
        let [record] = reply.answers.as_slice() else {
            return Err(io::Error::other("mock expected one DNS answer"));
        };
        require(
            reply.metadata.response_code == ResponseCode::NoError
                && record.name == *question.name(),
            "mock DNS response did not match its query",
        )?;
        let RData::A(address) = record.data else {
            return Err(io::Error::other("mock answer was not IPv4"));
        };
        self.cached = Some((question, address.0));
        Ok(address.0)
    }

    pub(crate) async fn exchange(
        &mut self,
        question: Query,
        dnssec_ok: Option<bool>,
    ) -> io::Result<Message> {
        if self.connection.is_none() {
            self.open().await?;
        }
        let mut request = Message::query();
        request.metadata.recursion_desired = true;
        request.add_query(question);
        if let Some(dnssec_ok) = dnssec_ok {
            let mut edns = Edns::new();
            edns.set_dnssec_ok(dnssec_ok);
            request.set_edns(edns);
        }
        let wire = request.to_vec().map_err(io::Error::other)?;
        let name = self.name;
        let mut guard = ExchangeGuard {
            connection: &mut self.connection,
            complete: false,
        };
        let wire = match guard
            .connection
            .as_mut()
            .expect("mock opened its connection")
        {
            Connection::Dot(tls) => {
                encrypted_peer::write_frame(tls, &wire).await?;
                encrypted_peer::read_frame(tls)
                    .await?
                    .ok_or_else(|| io::Error::other("mock peer closed without an answer"))?
            }
            Connection::Doh2(sender) => {
                let request = Request::builder()
                    .method(Method::POST)
                    .uri(format!("https://{}{PATH}", name))
                    .header(header::CONTENT_TYPE, DNS_MIME)
                    .body(())
                    .map_err(io::Error::other)?;
                let mut sender = sender.clone().ready().await.map_err(io::Error::other)?;
                let (reply, mut stream) = sender
                    .send_request(request, false)
                    .map_err(io::Error::other)?;
                stream
                    .send_data(Bytes::from(wire), true)
                    .map_err(io::Error::other)?;
                let reply = reply.await.map_err(io::Error::other)?;
                require(
                    reply.status() == StatusCode::OK
                        && reply
                            .headers()
                            .get(header::CONTENT_TYPE)
                            .is_some_and(|value| value == DNS_MIME),
                    "mock received an invalid HTTP DNS response",
                )?;
                encrypted_peer::read_body(reply.into_body()).await?
            }
        };
        let reply = Message::from_vec(&wire).map_err(io::Error::other)?;
        require(
            reply.metadata.id == request.metadata.id && reply.queries == request.queries,
            "mock DNS response did not match its query",
        )?;
        guard.complete = true;
        Ok(reply)
    }
}
