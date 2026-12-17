//! Q026. Real TCP and UDP ingress, the workspace dispatcher, one bounded worker
//! and an independent forwarding socket. Each case owns a fresh cache.
use std::io;
use std::net::Ipv4Addr;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use hickory_resolver::config::ConnectionConfig;
use hickory_resolver::proto::{
    op::{Edns, Message, ResponseCode},
    rr::{
        RData, Record,
        rdata::{A, opt::EdnsOption},
    },
};
use serde::{Deserialize, Serialize};
use tdns_engine::{Dispatcher, ForwardRoute, Lookup, Resolve};
use tdns_transport::{ClientRequest, Ingress, IngressLimits, bind_dns, serve_tcp, serve_udp};
use tdns_wire::datagram::Datagram;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::time::{Instant, sleep, timeout};

use super::query;
use crate::{
    Peer, ROUTES,
    adapter::{Adapter, forwarding_builder},
    cache::{Cache, Clock},
    require,
    worker::{Failure, Limits, Workers},
};

#[derive(Deserialize)]
struct Inputs {
    first_id: u16,
    client_timeout_ms: u64,
    forwarder_timeout_ms: u64,
    observation_ms: u64,
    join_delay_ms: Option<u64>,
    disconnect_wait_ms: Option<u64>,
    address: Ipv4Addr,
    ttl: u32,
}

#[derive(Serialize)]
pub struct Trial {
    exchanges: Vec<(Vec<u8>, Vec<u8>)>,
    peer_before: usize,
    peer_after: usize,
    waiters_after_deadline: usize,
    peak_waiters: usize,
    published: bool,
    tcp_frame: Option<Vec<u8>>,
}

struct NoLocal;
impl Lookup for NoLocal {
    async fn lookup(&self, _: &Datagram, _: Ingress) -> Option<Datagram> {
        None
    }
}

struct Shared {
    workers: Arc<Workers>,
    client_budget: Duration,
}

impl Resolve for Shared {
    async fn resolve(
        &self,
        request: &Datagram,
        ingress: Ingress,
        route: Option<ForwardRoute<'_>>,
    ) -> Option<Datagram> {
        if route.is_some() {
            return None;
        }
        let incoming = Message::from_vec(&request.encode_public().ok()?).ok()?;
        let [question] = incoming.queries.as_slice() else {
            return None;
        };
        if *question != query() {
            return None;
        }
        let deadline = ingress.deadline.min(Instant::now() + self.client_budget);
        let mut reply = Message::response(incoming.metadata.id, incoming.metadata.op_code);
        reply.metadata.recursion_desired = true;
        reply.metadata.recursion_available = true;
        reply.add_query(question.clone());
        let mut opt = Edns::new();
        opt.set_max_payload(1232);
        match self.workers.resolve(0, question.clone(), deadline).await {
            Ok(answer) => {
                reply.add_answer(Record::from_rdata(
                    question.name().clone(),
                    answer.ttl,
                    RData::A(A(answer.data.address()?)),
                ));
            }
            Err(Failure::CallerDeadline) => {
                reply.metadata.response_code = ResponseCode::ServFail;
                opt.options_mut().insert(EdnsOption::Unknown(
                    15,
                    b"\x00\x00Waiting for resolver. Please try again.".to_vec(),
                ));
            }
            Err(error) => {
                eprintln!("shared client failure: {error}");
                return None;
            }
        }
        if incoming.edns.is_some() {
            reply.set_edns(opt);
        }
        Datagram::decode(&reply.to_vec().ok()?).ok()
    }
}

fn request(id: u16) -> io::Result<Vec<u8>> {
    let mut message = Message::query();
    message.metadata.id = id;
    message.metadata.recursion_desired = true;
    message.add_query(query());
    let mut opt = Edns::new();
    opt.set_max_payload(1232);
    message.set_edns(opt);
    message.to_vec().map_err(io::Error::other)
}

async fn receive(socket: &UdpSocket) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0; 1232];
    let length = socket.recv(&mut bytes).await?;
    bytes.truncate(length);
    Ok(bytes)
}

fn pending(socket: &UdpSocket) -> io::Result<()> {
    match socket.try_recv(&mut [0; 1232]) {
        Err(err) if err.kind() == io::ErrorKind::WouldBlock => Ok(()),
        Err(err) => Err(err),
        Ok(_) => Err(io::Error::other(
            "unexpected early or duplicate UDP response",
        )),
    }
}

pub async fn run() -> io::Result<Vec<Trial>> {
    let mut trials = Vec::new();
    for spec in [
        include_str!("../../../../evidence/s05/resolver-sharing-inputs.json"),
        include_str!("../../../../evidence/s05/resolver-disconnect-inputs.json"),
    ] {
        trials.push(timeout(Duration::from_secs(6), trial(serde_json::from_str(spec)?)).await??);
    }
    Ok(trials)
}

fn pool(worker_budget: Duration) -> io::Result<Arc<Workers>> {
    let route = ROUTES[0];
    let mut builder = forwarding_builder(route, ConnectionConfig::udp(), Some(worker_budget))?;
    // One long attempt for the controlled reference, with no second answer cache.
    let opts = builder.options_mut();
    opts.attempts = 1;
    opts.timeout = worker_budget;
    opts.cache_size = 0;
    let adapter = Adapter::HickoryForward(Box::new(builder.build().map_err(io::Error::other)?));
    let cache = Cache::new(
        Arc::new(Clock::default()),
        NonZeroUsize::new(2).unwrap(),
        0,
        0,
    );
    let workers = Arc::new(
        Workers::new(
            vec![Arc::new(adapter)],
            Limits {
                workers: 1,
                queue: 0,
                waiters: 2,
                worker_budget,
                stale_wait: Duration::ZERO,
                retain_after_last_waiter: false,
            },
            Some(cache),
        )
        .retain_cache_fills(),
    );
    Ok(workers)
}

mod prefetch;
pub use prefetch::replay as prefetch_replay;

async fn trial(inputs: Inputs) -> io::Result<Trial> {
    let client_budget = Duration::from_millis(inputs.client_timeout_ms);
    let worker_budget = Duration::from_millis(inputs.forwarder_timeout_ms);
    let observe = Duration::from_millis(inputs.observation_ms);
    let peer = Peer::bind(ROUTES[0].peer).await?;
    let workers = pool(worker_budget)?;
    let dispatcher = Arc::new(Dispatcher::new(
        NoLocal,
        Shared {
            workers: workers.clone(),
            client_budget,
        },
        |ingress: Ingress| ingress.peer.ip().is_loopback(),
        1232,
    )?);
    let handler = move |request: ClientRequest| {
        let engine = dispatcher.clone();
        async move { engine.dispatch(request).await }
    };
    let (tcp, udp) = bind_dns((Ipv4Addr::LOCALHOST, 0).into()).await?;
    let addr = udp.local_addr()?;
    let (stop, mut udp_stop) = watch::channel(false);
    let mut tcp_stop = udp_stop.clone();
    let limits = IngressLimits {
        request_timeout: worker_budget,
        ..IngressLimits::default()
    };
    let udp_server = tokio::spawn(serve_udp(udp, limits, handler.clone(), async move {
        let _ = udp_stop.changed().await;
    }));
    let tcp_server = tokio::spawn(serve_tcp(tcp, limits, handler, async move {
        let _ = tcp_stop.changed().await;
    }));
    let a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    a.connect(addr).await?;
    b.connect(addr).await?;
    let first = request(inputs.first_id)?;
    let mut exchanges = Vec::new();
    let mut events = Vec::new();
    let mut tcp_frame = None;
    let mut tcp = if inputs.disconnect_wait_ms.is_some() {
        let mut stream = TcpStream::connect(addr).await?;
        let mut frame = (first.len() as u16).to_be_bytes().to_vec();
        frame.extend_from_slice(&first);
        stream.write_all(&frame).await?;
        tcp_frame = Some(frame);
        Some(stream)
    } else {
        None
    };
    let sent = Instant::now();
    if tcp.is_none() {
        a.send(&first).await?;
    }
    let held = peer.hold_forwarded_query(&mut events).await?;
    require(
        held.remote.ip() == ROUTES[0].source && workers.counts().workers == 1,
        "missing live forwarding worker",
    )?;
    let mut second = None;
    if let Some(wait) = inputs.disconnect_wait_ms {
        drop(tcp.take());
        sleep(Duration::from_millis(wait)).await;
    } else {
        sleep(Duration::from_millis(inputs.join_delay_ms.unwrap())).await;
        let bytes = request(inputs.first_id + 1)?;
        let joined = Instant::now();
        b.send(&bytes).await?;
        second = Some((bytes, joined));
        let reply = receive(&a).await?;
        require(
            sent.elapsed() >= client_budget && joined.elapsed() < client_budget,
            "first deadline not between sends and second deadline",
        )?;
        exchanges.push((first, reply));
        pending(&b)?;
    }
    sleep(observe).await;
    let state = workers.counts();
    let active = usize::from(second.is_some());
    require(
        state.workers == 1
            && state.waiters == active
            && state.started == 1
            && state.peak_waiters == active + 1,
        "worker or waiter state differs after first caller left",
    )?;
    pending(&b)?;
    // Drain every additional attempt, including any retransmissions while held.
    let mut buf = [0; 4096];
    let mut peer_before = events.len();
    while peer.socket.try_recv_from(&mut buf).is_ok() {
        peer_before += 1;
    }
    peer.release_with_ttl(&held, inputs.address, inputs.ttl)
        .await?;
    if let Some((bytes, joined)) = second {
        let reply = receive(&b).await?;
        require(
            joined.elapsed() < client_budget,
            "second client missed its own deadline",
        )?;
        exchanges.push((bytes, reply));
    }
    while workers.counts().workers != 0 {
        sleep(Duration::from_millis(2)).await;
    }
    let state = workers.counts();
    require(
        state.completed == 1 && state.waiters == 0 && state.cancelled == 0 && state.workers == 0,
        "orphan or missing worker",
    )?;
    let published = workers.cache_entry(0, query()).is_some();
    let warm = request(inputs.first_id + 1 + active as u16)?;
    a.send(&warm).await?;
    exchanges.push((warm, receive(&a).await?));
    sleep(observe).await;
    let mut peer_after = 0;
    while peer.socket.try_recv_from(&mut buf).is_ok() {
        peer_after += 1;
    }
    require(
        workers.counts().started == 1 && published && peer_after == 0,
        "warm lookup was not a cache hit",
    )?;
    stop.send(true).map_err(io::Error::other)?;
    udp_server.await??;
    tcp_server.await??;
    eprintln!(
        "shared clients {}: peer attempts {peer_before}/{peer_after}, peak waiters {}, remaining {active}",
        inputs.first_id, state.peak_waiters
    );
    Ok(Trial {
        exchanges,
        peer_before,
        peer_after,
        waiters_after_deadline: active,
        peak_waiters: state.peak_waiters,
        published,
        tcp_frame,
    })
}
