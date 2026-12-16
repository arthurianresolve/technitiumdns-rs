//! S03-EARLY-002 / Q037. Run tools/transport/check_encrypted.sh on Linux.
//! One client and one real listener per process. Memory and CPU include both.
//! Each cycle holds a large response, observes cancellation of an independent
//! lookup, closes the connection and verifies the sole slot on a fresh one.
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::Instant;

use tokio::runtime::Handle;
use tokio::time::sleep;

use super::*;

const CYCLES: usize = 24;
const DEADLINE: Duration = Duration::from_millis(200);
const HOLD: Duration = Duration::from_millis(150);
const CYCLE_LIMIT: Duration = Duration::from_secs(2);
const STOP_LIMIT: Duration = Duration::from_secs(1);
const RUN_LIMIT: Duration = Duration::from_secs(30);
const CPU_LIMIT_MS: u64 = 5_000;
const PEAK_LIMIT_KIB: u64 = 96 * 1024;
const GROWTH_LIMIT_KIB: u64 = 16 * 1024;
const TASK_LIMIT: usize = 32;
const LARGE: usize = u16::MAX as usize;

fn held_query() -> Vec<u8> {
    let mut packet = query(0);
    packet[13] = b'h';
    packet
}

fn get(packet: &[u8]) -> Request<()> {
    Request::get(format!(
        "https://localhost/dns-query?dns={}",
        URL_SAFE_NO_PAD.encode(packet)
    ))
    .body(())
    .unwrap()
}

#[derive(Default)]
struct Probe {
    pending: Arc<PendingLookup>,
    started: AtomicUsize,
    released: AtomicUsize,
    peak_pending: AtomicUsize,
    expired: AtomicUsize,
    max_hold_us: AtomicUsize,
    large: AtomicUsize,
    replies: AtomicUsize,
    peak_tasks: AtomicUsize,
    max_drop_us: AtomicUsize,
}

struct Lookup<'a> {
    probe: &'a Probe,
    deadline: tokio::time::Instant,
}

impl Drop for Lookup<'_> {
    fn drop(&mut self) {
        if tokio::time::Instant::now() >= self.deadline {
            self.probe.expired.fetch_add(1, Relaxed);
        }
        self.probe.released.fetch_add(1, Relaxed);
    }
}

impl Probe {
    fn sample(&self) {
        let tasks = Handle::current().metrics().num_alive_tasks();
        self.peak_tasks.fetch_max(tasks, Relaxed);
        assert!(tasks <= TASK_LIMIT);
    }

    async fn dispatch(self: Arc<Self>, request: ClientRequest) -> Option<Vec<u8>> {
        self.sample();
        if request.payload == pending_query() {
            let started = self.started.fetch_add(1, Relaxed) + 1;
            self.peak_pending
                .fetch_max(started - self.released.load(Relaxed), Relaxed);
            let _lookup = Lookup {
                probe: &self,
                deadline: request.ingress.deadline,
            };
            return self.pending.clone().dispatch(request).await;
        }
        let mut reply = answer(request.payload);
        if reply[13] == b'h' {
            self.large.fetch_add(1, Relaxed);
            // Synthetic transport bytes only. No zone data or recursion.
            reply.resize(LARGE, 0);
        } else {
            self.replies.fetch_add(1, Relaxed);
        }
        Some(reply)
    }

    fn held_since(&self, start: Instant) {
        self.sample();
        self.max_hold_us
            .fetch_max(start.elapsed().as_micros() as usize, Relaxed);
    }

    async fn cancel(&self, limit: Duration, reset: impl FnOnce()) {
        self.pending.entered.notified().await;
        self.sample();
        let start = Instant::now();
        reset();
        timeout(limit, self.pending.cancelled.notified())
            .await
            .expect("pending lookup was not dropped promptly");
        self.max_drop_us
            .fetch_max(start.elapsed().as_micros() as usize, Relaxed);
    }

    fn complete(&self) -> bool {
        self.started.load(Relaxed) == CYCLES
            && self.released.load(Relaxed) == CYCLES
            && self.replies.load(Relaxed) == CYCLES
            && self.large.load(Relaxed) >= CYCLES
    }
}

#[test]
fn unchanged_replies_do_not_mask_an_unreleased_lookup() {
    let probe = Probe::default();
    for count in [
        &probe.started,
        &probe.released,
        &probe.large,
        &probe.replies,
    ] {
        count.store(CYCLES, Relaxed);
    }
    assert!(probe.complete());
    probe.released.fetch_sub(1, Relaxed);
    assert!(!probe.complete());
}

struct Client {
    local: SocketAddr,
    cert: CertificateDer<'static>,
    probe: Arc<Probe>,
}

impl Client {
    async fn dot(&self, packet: Vec<u8>) {
        // Withhold all reads. A finite pipeline exceeds the local TCP send
        // buffer. Require a partial pipeline and reuse while the reader is
        // still open, so a client disconnect cannot explain the release.
        const PIPELINE: usize = 96;
        let config = client_config(self.cert.clone(), b"dot");
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(4096).unwrap();
        let mut slow = TlsConnector::from(Arc::new(config.clone()))
            .connect(
                ServerName::try_from("localhost").unwrap(),
                socket.connect(self.local).await.unwrap(),
            )
            .await
            .unwrap();
        let before = self.probe.large.load(Relaxed);
        let start = Instant::now();
        slow.write_all(&dns_frame(&held_query()).repeat(PIPELINE))
            .await
            .unwrap();
        let mut pending = tls_client(config.clone(), self.local).await.unwrap();
        let processed = self.probe.large.load(Relaxed) - before;
        assert!(
            (1..PIPELINE).contains(&processed),
            "no stalled write observed"
        );
        assert!(start.elapsed() >= DEADLINE);
        self.probe.held_since(start);
        drop(slow);

        // DoT has no stream reset. The same request deadline must cancel
        // an active lookup and release its connection without a peer close.
        pending
            .write_all(&dns_frame(&pending_query()))
            .await
            .unwrap();
        self.probe.cancel(STOP_LIMIT, || {}).await;
        let mut fresh = tls_client(config, self.local).await.unwrap();
        fresh.write_all(&dns_frame(&packet)).await.unwrap();
        let expected = dns_frame(&answer(packet));
        let mut received = vec![0; expected.len()];
        fresh.read_exact(&mut received).await.unwrap();
        assert_eq!(received, expected);
    }

    async fn doh2(&self, packet: Vec<u8>) {
        for stress in [true, false] {
            let tls = tls_client(client_config(self.cert.clone(), b"h2"), self.local)
                .await
                .unwrap();
            let (mut client, connection) = h2::client::Builder::new()
                .initial_window_size(1024)
                .handshake::<_, Bytes>(tls)
                .await
                .unwrap();
            let driver = tokio::spawn(connection);
            client = client.ready().await.unwrap();
            if stress {
                let (response, mut body) = client.send_request(get(&held_query()), true).unwrap();
                let held = response.await.unwrap();
                assert_http(&held, StatusCode::OK, LARGE);
                let start = Instant::now();
                sleep(HOLD).await;
                self.probe.held_since(start);
                assert!(!held.body().is_end_stream());
                body.send_reset(h2::Reason::CANCEL);
                let (response, mut body) = client
                    .ready()
                    .await
                    .unwrap()
                    .send_request(get(&pending_query()), true)
                    .unwrap();
                self.probe
                    .cancel(DEADLINE / 2, || body.send_reset(h2::Reason::CANCEL))
                    .await;
                assert!(response.await.unwrap_err().is_reset());
            } else {
                let (response, _) = client.send_request(get(&packet), true).unwrap();
                let mut response = response.await.unwrap();
                assert_http(&response, StatusCode::OK, packet.len());
                let mut wire = Vec::new();
                while let Some(bytes) = response.body_mut().data().await {
                    wire.extend_from_slice(&bytes.unwrap());
                }
                assert_eq!(wire, answer(packet.clone()));
            }
            driver.abort();
            let _ = driver.await;
        }
    }

    async fn doq(&self, connection: &quinn::Connection, packet: Option<&[u8]>) {
        async fn send(connection: &quinn::Connection, packet: &[u8]) -> quinn::RecvStream {
            let (mut send, receive) = connection.open_bi().await.unwrap();
            send.write_all(&dns_frame(packet)).await.unwrap();
            send.finish().unwrap();
            receive
        }
        if let Some(packet) = packet {
            let mut reply = send(connection, packet).await;
            assert_eq!(
                reply.read_to_end(512).await.unwrap(),
                dns_frame(&answer(packet.to_vec()))
            );
        } else {
            let mut held = send(connection, &held_query()).await;
            let mut size = [0; 2];
            held.read_exact(&mut size).await.unwrap();
            assert_eq!(u16::from_be_bytes(size), u16::MAX);
            let start = Instant::now();
            sleep(HOLD).await;
            self.probe.held_since(start);
            held.stop(3u8.into()).unwrap();
            let mut pending = send(connection, &pending_query()).await;
            self.probe
                .cancel(DEADLINE / 2, || pending.stop(3u8.into()).unwrap())
                .await;
        }
    }

    async fn doh3(&self, connection: &quinn::Connection, packet: Option<&[u8]>) {
        use h3::error::Code;
        let (mut driver, mut client) =
            h3::client::new(h3_quinn::Connection::new(connection.clone()))
                .await
                .unwrap();
        let driver = tokio::spawn(async move { driver.wait_idle().await });
        if let Some(packet) = packet {
            let mut stream = client.send_request(get(packet)).await.unwrap();
            stream.finish().await.unwrap();
            assert_http(
                &stream.recv_response().await.unwrap(),
                StatusCode::OK,
                packet.len(),
            );
            let mut wire = Vec::new();
            while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                wire.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
            }
            assert_eq!(wire, answer(packet.to_vec()));
        } else {
            let mut held = client.send_request(get(&held_query())).await.unwrap();
            held.finish().await.unwrap();
            assert_http(&held.recv_response().await.unwrap(), StatusCode::OK, LARGE);
            let start = Instant::now();
            sleep(HOLD).await;
            self.probe.held_since(start);
            held.stop_sending(Code::H3_REQUEST_CANCELLED);
            let mut pending = client.send_request(get(&pending_query())).await.unwrap();
            pending.finish().await.unwrap();
            self.probe
                .cancel(DEADLINE / 2, || {
                    pending.stop_sending(Code::H3_REQUEST_CANCELLED)
                })
                .await;
        }
        driver.abort();
        let _ = driver.await;
    }

    fn endpoint(&self, protocol: Transport) -> quinn::Endpoint {
        let alpn: &[u8] = if protocol == Transport::Doq {
            b"doq"
        } else {
            b"h3"
        };
        let crypto = QuicClientConfig::try_from(client_config(self.cert.clone(), alpn)).unwrap();
        let mut config = quinn::ClientConfig::new(Arc::new(crypto));
        let mut flow = quinn::TransportConfig::default();
        flow.stream_receive_window(1024u32.into());
        config.transport_config(Arc::new(flow));
        let mut endpoint = quinn::Endpoint::client(loopback()).unwrap();
        endpoint.set_default_client_config(config);
        endpoint
    }

    async fn quic(&self, endpoint: &quinn::Endpoint, protocol: Transport, packet: &[u8]) {
        for fresh in [None, Some(packet)] {
            let connection = endpoint
                .connect(self.local, "localhost")
                .unwrap()
                .await
                .unwrap();
            if protocol == Transport::Doq {
                self.doq(&connection, fresh).await;
            } else {
                self.doh3(&connection, fresh).await;
            }
            connection.close(0u8.into(), b"cycle finished");
            drop(connection);
            endpoint.wait_idle().await;
        }
    }
}

// Linux reports process times in CLK_TCK units. Field 2 (comm) may
// contain spaces and parentheses. Fields 14 and 15 are user and system.
fn cpu_ticks() -> u64 {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap();
    let mut fields = stat.rsplit_once(')').unwrap().1.split_whitespace().skip(11);
    let mut next = || fields.next().unwrap().parse::<u64>().unwrap();
    next() + next()
}

fn memory_kib(field: &str) -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let mut value = status
        .lines()
        .find_map(|line| line.strip_prefix(field))
        .unwrap()
        .split_whitespace();
    let kib = value.next().unwrap().parse().unwrap();
    assert_eq!(value.next(), Some("kB"));
    kib
}

async fn measure(protocol: Transport) {
    let clock = std::process::Command::new("getconf")
        .arg("CLK_TCK")
        .output()
        .unwrap();
    assert!(clock.status.success());
    let hz: u64 = std::str::from_utf8(&clock.stdout)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let baseline = memory_kib("VmRSS:");
    let ticks = cpu_ticks();
    let start = Instant::now();
    let (identity, cert) = certificate();
    let limits = IngressLimits {
        slots: NonZeroUsize::MIN,
        slots_per_peer: NonZeroUsize::MIN,
        request_timeout: DEADLINE,
        ..IngressLimits::default()
    };
    let (stop, wait) = oneshot::channel();
    let shutdown = async { wait.await.unwrap() };
    let probe = Arc::new(Probe::default());
    let server = probe.clone();
    let handler = move |request| server.clone().dispatch(request);
    let (local, listener) = match protocol {
        Transport::Dot | Transport::Doh2 => {
            let socket = TcpListener::bind(loopback()).await.unwrap();
            (
                socket.local_addr().unwrap(),
                tokio::spawn(async move {
                    if protocol == Transport::Dot {
                        serve_dot(socket, &identity, limits, handler, shutdown).await
                    } else {
                        serve_doh2(socket, &identity, limits, handler, shutdown).await
                    }
                }),
            )
        }
        Transport::Doq | Transport::Doh3 => {
            let mode = if protocol == Transport::Doq {
                QuicProtocol::Doq
            } else {
                QuicProtocol::Doh3
            };
            let socket = QuicListener::bind(loopback(), mode, &identity, limits).unwrap();
            (
                socket.local_addr().unwrap(),
                tokio::spawn(socket.serve(handler, shutdown)),
            )
        }
        _ => unreachable!(),
    };
    let client = Client {
        local,
        cert,
        probe: probe.clone(),
    };
    let endpoint =
        matches!(protocol, Transport::Doq | Transport::Doh3).then(|| client.endpoint(protocol));
    let mut worst = Duration::ZERO;
    for cycle in 0..CYCLES {
        let began = Instant::now();
        let mut packet = query(0);
        packet[13] = b'A' + cycle as u8;
        timeout(CYCLE_LIMIT, async {
            match protocol {
                Transport::Dot => client.dot(packet).await,
                Transport::Doh2 => client.doh2(packet).await,
                Transport::Doq | Transport::Doh3 => {
                    client
                        .quic(endpoint.as_ref().unwrap(), protocol, &packet)
                        .await
                }
                _ => unreachable!(),
            }
        })
        .await
        .expect("held reader, cancellation and reconnection exceeded cycle limit");
        worst = worst.max(began.elapsed());
        probe.sample();
        assert_eq!(probe.replies.load(Relaxed), cycle + 1);
    }
    drop(endpoint);
    let stopping = Instant::now();
    stop.send(()).unwrap();
    timeout(STOP_LIMIT, async {
        listener.await.unwrap().unwrap();
        while Handle::current().metrics().num_alive_tasks() != 0 {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("listener or transport task failed to drain");
    let shutdown = stopping.elapsed();
    sleep(Duration::from_millis(250)).await;
    let settled = memory_kib("VmRSS:");
    let peak = memory_kib("VmHWM:");
    let cpu_ms = ((cpu_ticks() - ticks) * 1000).div_ceil(hz);
    let remaining = Handle::current().metrics().num_alive_tasks();
    println!(
        "S03-EARLY-002 {protocol:?} cycles={CYCLES} pending={} released={} expired={} peak_pending={} max_hold_us={} large={} replies={} sampled_tasks={} remaining_tasks={remaining} max_drop_us={} max_cycle_ms={} shutdown_us={} elapsed_ms={} cpu_ms={cpu_ms} hz={hz} baseline_kib={baseline} peak_kib={peak} settled_kib={settled}",
        probe.started.load(Relaxed),
        probe.released.load(Relaxed),
        probe.expired.load(Relaxed),
        probe.peak_pending.load(Relaxed),
        probe.max_hold_us.load(Relaxed),
        probe.large.load(Relaxed),
        probe.replies.load(Relaxed),
        probe.peak_tasks.load(Relaxed),
        probe.max_drop_us.load(Relaxed),
        worst.as_millis(),
        shutdown.as_micros(),
        start.elapsed().as_millis()
    );
    assert!(probe.complete());
    assert_eq!(probe.peak_pending.load(Relaxed), 1);
    // A request deadline must not be credited as a successful stream reset.
    let expired = if protocol == Transport::Dot {
        CYCLES
    } else {
        0
    };
    assert_eq!(probe.expired.load(Relaxed), expired);
    assert_eq!(remaining, 0);
    assert!(cpu_ms <= CPU_LIMIT_MS);
    assert!(peak <= PEAK_LIMIT_KIB);
    assert!(settled <= baseline + GROWTH_LIMIT_KIB);
}

#[tokio::test]
#[ignore = "Linux isolated process measurements via tools/transport/check_encrypted.sh"]
async fn dot() {
    timeout(RUN_LIMIT, measure(Transport::Dot)).await.unwrap();
}

#[tokio::test]
#[ignore = "Linux isolated process measurements via tools/transport/check_encrypted.sh"]
async fn doh2() {
    timeout(RUN_LIMIT, measure(Transport::Doh2)).await.unwrap();
}

#[tokio::test]
#[ignore = "Linux isolated process measurements via tools/transport/check_encrypted.sh"]
async fn doq() {
    timeout(RUN_LIMIT, measure(Transport::Doq)).await.unwrap();
}

#[tokio::test]
#[ignore = "Linux isolated process measurements via tools/transport/check_encrypted.sh"]
async fn doh3() {
    timeout(RUN_LIMIT, measure(Transport::Doh3)).await.unwrap();
}
