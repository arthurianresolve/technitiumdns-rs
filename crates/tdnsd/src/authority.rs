use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tdns_authority::{MAX_BYTES, Snapshot, Store};
use tdns_engine::{Lookup, LookupResult};
use tdns_resolver::ForwarderNames;
use tdns_transport::Ingress;
use tdns_wire::datagram::Datagram;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;
use tokio::task::{JoinSet, spawn_blocking};

const PUBLICATION_BUDGET: Duration = Duration::from_secs(5);

pub(crate) enum Authority {
    Disabled,
    Static(Snapshot),
    Durable(Arc<Store>),
}

impl Lookup for Authority {
    async fn lookup(&self, query: &Datagram, ingress: Ingress) -> Option<Datagram> {
        self.lookup_route(query, ingress, false).await.into_answer()
    }

    async fn lookup_route(
        &self,
        query: &Datagram,
        ingress: Ingress,
        recursion_available: bool,
    ) -> LookupResult {
        match self {
            Self::Disabled => LookupResult::Miss,
            Self::Static(snapshot) => snapshot
                .for_ingress(ingress.peer.ip(), ingress.listener.ip())
                .lookup(query, recursion_available),
            Self::Durable(store) => store
                .snapshot()
                .for_ingress(ingress.peer.ip(), ingress.listener.ip())
                .lookup(query, recursion_available),
        }
    }
}

fn read(path: &Path, state: Option<&Path>) -> io::Result<Vec<u8>> {
    let path = path.canonicalize()?;
    if state.is_some_and(|dir| path.starts_with(dir)) || !path.is_file() {
        return Err(io::Error::other(
            "expected a regular authority input outside the state directory",
        ));
    }
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn check_publication(stop: &watch::Receiver<bool>, deadline: Instant) -> io::Result<()> {
    if *stop.borrow() || stop.has_changed().is_err() {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "authority publication cancelled by shutdown",
        ));
    }
    if Instant::now() >= deadline {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "authority publication deadline expired",
        ));
    }
    Ok(())
}

fn publish(
    store: &Store,
    source: &Path,
    state: &Path,
    stop: &watch::Receiver<bool>,
    deadline: Instant,
    routes: &ForwarderNames,
) -> io::Result<()> {
    let check = || check_publication(stop, deadline);
    check()?;
    let bytes = read(source, Some(state))?;
    store.publish_validated(&bytes, check, |snapshot| {
        snapshot.check_forwarders(|name| routes.contains(name))
    })
}

pub(crate) fn load(
    config: Option<PathBuf>,
    state: Option<PathBuf>,
    listening: bool,
    services: &mut JoinSet<io::Result<()>>,
    stop: watch::Receiver<bool>,
    routes: ForwarderNames,
) -> io::Result<Authority> {
    if config.is_none() && state.is_none() {
        return Ok(Authority::Disabled);
    }
    if !listening {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "authority configuration requires a DNS listener",
        ));
    }
    let Some(dir) = state else {
        let path = config.ok_or_else(|| io::Error::other("missing authority input"))?;
        let snapshot = Snapshot::parse(&read(&path, None)?)?;
        snapshot.check_forwarders(|name| routes.contains(name))?;
        return Ok(Authority::Static(snapshot));
    };
    let store = Arc::new(Store::open(&dir)?);
    if let Some(path) = config {
        let dir = dir.canonicalize()?;
        publish(
            &store,
            &path,
            &dir,
            &stop,
            Instant::now() + PUBLICATION_BUDGET,
            &routes,
        )?;
        let mut reload = signal(SignalKind::hangup())?;
        let active = Arc::clone(&store);
        services.spawn(async move {
            let shutdown = crate::wait_for_shutdown(stop.clone());
            tokio::pin!(shutdown);
            loop {
                tokio::select! {
                    biased;
                    _ = &mut shutdown => return Ok(()),
                    event = reload.recv() => {
                        if event.is_none() {return Err(io::Error::other("lost authority reload signal"));}
                    }
                }
                // Include worker queue time. Always join the writer: dropping a
                // timed-out blocking task would leave it free to publish later.
                let deadline = Instant::now() + PUBLICATION_BUDGET;
                let store = Arc::clone(&active);
                let source = path.clone();
                let state = dir.clone();
                let cancel = stop.clone();
                let routes = routes.clone();
                let result = spawn_blocking(move || {
                    publish(&store, &source, &state, &cancel, deadline, &routes)
                }).await?;
                match result {
                    Ok(()) => eprintln!("tdnsd: authority published {}",active.snapshot().generation()),
                    Err(error) => eprintln!(
                        "tdnsd: authority reload failed: {error} (serving generation {})",
                        active.snapshot().generation()
                    ),
                }
            }
        });
    } else {
        let snapshot = store.snapshot();
        if snapshot.generation() == 0 {
            return Err(io::Error::other(
                "authority state has no committed generation",
            ));
        }
        snapshot.check_forwarders(|name| routes.contains(name))?;
    }
    Ok(Authority::Durable(store))
}

#[cfg(test)]
mod publication_tests {
    use super::*;
    use std::fs;

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            for id in 0u64.. {
                let path = std::env::temp_dir()
                    .join(format!("tdnsd-validation-{}-{id}", std::process::id()));
                match fs::create_dir(&path) {
                    Ok(()) => return Self(path),
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(e) => panic!("test directory: {e}"),
                }
            }
            unreachable!()
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn q033_missing_forwarder_blocks_static_recovered_and_replayed_startup() {
        let dir = TestDir::new();
        let state = dir.0.join("state");
        let input = dir.0.join("zones.json");
        let manifest = br#"{"generation":1,"zones":[{
        "origin":"lab.example.com.","forwarder":"withdrawn","serial":1,"records":[]
    }]}"#;
        fs::write(&input, manifest).unwrap();
        let reject = |config, state| {
            let (_sender, stop) = watch::channel(false);
            let mut services = JoinSet::new();
            let Err(error) = load(
                config,
                state,
                true,
                &mut services,
                stop,
                ForwarderNames::default(),
            ) else {
                panic!("accepted manifest with a missing route")
            };
            assert!(error.to_string().contains("forwarder unavailable"));
            assert!(services.is_empty());
        };
        reject(Some(input.clone()), None);
        reject(Some(input.clone()), Some(state.clone()));
        assert!(!state.join("authority.json").exists());
        // The committed bytes are valid when the named route is present.
        let store = Store::open(&state).unwrap();
        store
            .publish_validated(
                manifest,
                || Ok(()),
                |s| s.check_forwarders(|name| name == "withdrawn"),
            )
            .unwrap();
        drop(store);
        reject(None, Some(state.clone()));
        reject(Some(input), Some(state.clone()));
        assert_eq!(fs::read(state.join("authority.json")).unwrap(), manifest);
    }

    #[test]
    fn q034_publication_checks_real_deadline_and_shutdown_channel() {
        let (sender, stop) = watch::channel(false);
        let deadline = Instant::now() + PUBLICATION_BUDGET;
        check_publication(&stop, deadline).unwrap();
        assert_eq!(
            check_publication(&stop, Instant::now()).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        sender.send_replace(true);
        assert_eq!(
            check_publication(&stop, deadline).unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
        let (sender, stop) = watch::channel(false);
        drop(sender);
        assert_eq!(
            check_publication(&stop, deadline).unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
    }

    #[tokio::test]
    async fn q034_shutdown_during_validation_joins_writer_without_publishing() {
        use std::sync::mpsc;

        let path = TestDir::new();
        let store = Arc::new(Store::open(&path.0).unwrap());
        store.publish(br#"{"generation":1,"zones":[]}"#).unwrap();
        let active = Arc::clone(&store);
        let (sender, stop) = watch::channel(false);
        let entered = Arc::new(tokio::sync::Notify::new());
        let validating = Arc::clone(&entered);
        let (resume, hold) = mpsc::channel();
        let writer = spawn_blocking(move || {
            let deadline = Instant::now() + PUBLICATION_BUDGET;
            active.publish_validated(
                br#"{"generation":2,"zones":[]}"#,
                || check_publication(&stop, deadline),
                |_| {
                    validating.notify_one();
                    hold.recv_timeout(PUBLICATION_BUDGET)
                        .map_err(io::Error::other)
                },
            )
        });
        tokio::time::timeout(PUBLICATION_BUDGET, entered.notified())
            .await
            .unwrap();
        assert_eq!(store.snapshot().generation(), 1);
        sender.send_replace(true);
        resume.send(()).unwrap();
        assert_eq!(
            writer.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
        drop(store);
        // Reacquiring the exclusive lock immediately also checks writer lifetime.
        let recovered = Store::open(&path.0).unwrap();
        assert_eq!(recovered.snapshot().generation(), 1);
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
    use hickory_proto::rr::{Name, RData, Record, RecordType, rdata::A};
    use tdns_engine::{Dispatcher, ForwardRoute, Resolve, SilentDrop};
    use tdns_resolver::{Service, Setup};
    use tdns_transport::{ClientRequest, Ingress, Transport};
    use tdns_wire::datagram::Datagram;
    use tokio::net::UdpSocket;
    use tokio::time::{Instant, timeout};

    use super::{Authority, Snapshot};

    const CONTROL: &str = "outside.example.com.";

    // Count at the dispatcher boundary, before the real resolver checks its cache.
    struct ObservedService<'a> {
        entries: &'a AtomicUsize,
        service: Service,
    }

    impl Resolve for ObservedService<'_> {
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
            self.entries.fetch_add(1, Ordering::Relaxed);
            self.service.resolve_or_drop(request, ingress, route).await
        }
    }

    #[tokio::test]
    async fn q011_same_question_counts_resolver_entries_and_peer_requests() {
        const HOST: &str = "host.lab.example.com.";
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let config = serde_json::json!({"views":[{
            "clients":"127.0.0.1/32",
            "default":{"mode":"udp","address":peer.local_addr().unwrap(),"validate":false}
        }]})
        .to_string();
        let empty = br#"{"generation":1,"locally_served_zones":true,"zones":[]}"#;
        let primary = br#"{"generation":1,"locally_served_zones":true,"zones":[{
            "origin":"lab.example.com.","primary":"ns.lab.example.com.","serial":100,
            "records":[{"name":"host.lab.example.com.","type":"A","value":"192.0.2.2","ttl":60}]
        }]}"#;

        for (local, manifest) in [(false, empty.as_slice()), (true, primary.as_slice())] {
            // A new service gives each case a cold cache. Reuse it for the second read.
            let setup = Setup::read(config.as_bytes()).unwrap();
            let entries = AtomicUsize::new(0);
            let dispatcher = Dispatcher::new(
                Authority::Static(Snapshot::parse(manifest).unwrap()),
                ObservedService {
                    entries: &entries,
                    service: setup.service,
                },
                |ingress| {
                    setup
                        .clients
                        .iter()
                        .any(|net| net.contains(&ingress.peer.ip()))
                },
                1232,
            )
            .unwrap()
            .with_forwarding_policy(setup.policy);
            let exchange = async |id, owner: &str, authoritative: bool, counts: (usize, usize)| {
                let ingress = Ingress {
                    proxy_peer: None,
                    listener: "127.0.0.1:53".parse().unwrap(),
                    peer: "127.0.0.1:53001".parse().unwrap(),
                    transport: Transport::Udp,
                    deadline: Instant::now() + Duration::from_secs(4),
                };
                let mut query = Message::new(id, MessageType::Query, OpCode::Query);
                query.metadata.recursion_desired = true;
                let mut edns = Edns::new();
                edns.set_max_payload(1232);
                query.edns = Some(edns);
                query.add_query(Query::query(
                    Name::from_ascii(owner).unwrap(),
                    RecordType::A,
                ));
                let request = ClientRequest::new(ingress, query.to_vec().unwrap());
                let dispatch = dispatcher.dispatch(request);
                tokio::pin!(dispatch);
                let mut buf = [0; 4096];
                let mut peer_requests = 0;
                let upstream = A::new(192, 0, 2, 9);
                let wire = loop {
                    tokio::select! {
                        result = &mut dispatch => break result.unwrap(),
                        received = peer.recv_from(&mut buf) => {
                            let (len, from) = received.unwrap();
                            peer_requests += 1;
                            assert!(peer_requests <= counts.1, "unexpected upstream query for {id}");
                            assert!(from.ip().is_loopback());
                            let mut answer = Message::from_vec(&buf[..len]).unwrap();
                            assert_eq!(answer.metadata.message_type, MessageType::Query);
                            assert!(answer.metadata.recursion_desired);
                            assert_eq!(answer.queries, query.queries);
                            answer.metadata.message_type = MessageType::Response;
                            answer.metadata.recursion_available = true;
                            answer.edns = None;
                            answer.add_answer(Record::from_rdata(
                                query.queries[0].name.clone(), 60, RData::A(upstream),
                            ));
                            peer.send_to(&answer.to_vec().unwrap(), from).await.unwrap();
                        }
                        _ = tokio::time::sleep_until(ingress.deadline) => panic!("dispatch timed out for {id}"),
                    }
                };
                assert!(
                    timeout(Duration::from_millis(100), peer.recv_from(&mut buf))
                        .await
                        .is_err()
                );
                let observed = (entries.swap(0, Ordering::Relaxed), peer_requests);
                assert_eq!(
                    observed, counts,
                    "(resolver entries, peer requests) for {id}"
                );
                let reply = Message::from_vec(&wire).unwrap();
                assert_eq!(reply.metadata.id, id);
                assert_eq!(reply.metadata.message_type, MessageType::Response);
                assert!(!reply.metadata.truncation);
                assert_eq!(reply.queries, query.queries);
                assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
                assert_eq!(reply.metadata.authoritative, authoritative);
                assert!(reply.metadata.recursion_desired && reply.metadata.recursion_available);
                assert_eq!(reply.answers.len(), 1);
                assert_eq!(reply.answers[0].name, query.queries[0].name);
                assert_eq!(reply.answers[0].dns_class, query.queries[0].query_class());
                let address = if authoritative {
                    assert_eq!(reply.answers[0].ttl, 60);
                    A::new(192, 0, 2, 2)
                } else {
                    assert!((1..=60).contains(&reply.answers[0].ttl));
                    upstream
                };
                assert_eq!(reply.answers[0].data, RData::A(address));
            };
            if local {
                // S06-LOCAL-002. Verify the same observer still counts an unrelated miss.
                exchange(41003, HOST, true, (0, 0)).await;
                exchange(41004, HOST, true, (0, 0)).await;
                exchange(41015, CONTROL, false, (1, 1)).await;
            } else {
                // S06-LOCAL-001. A warm cache hit enters the resolver but skips its peer.
                exchange(41001, HOST, false, (1, 1)).await;
                exchange(41002, HOST, false, (1, 0)).await;
            }
        }
    }

    struct Counter<'a>(&'a AtomicUsize);

    impl Resolve for Counter<'_> {
        async fn resolve(
            &self,
            request: &Datagram,
            _: Ingress,
            _: Option<ForwardRoute<'_>>,
        ) -> Option<Datagram> {
            self.0.fetch_add(1, Ordering::Relaxed);
            assert_eq!(
                request.single_question().unwrap().0,
                &Name::from_ascii(CONTROL).unwrap()
            );
            Some(request.reply(ResponseCode::NoError, true, 1232))
        }
    }

    #[tokio::test]
    async fn q011_native_authority_bypasses_resolver_in_both_views() {
        let snapshot = Snapshot::parse(br#"{"generation":1,"zones":[{
            "origin":"lab.example.com.","primary":"ns.lab.example.com.","serial":1,
            "records":[
                {"name":"ns.lab.example.com.","type":"A","value":"192.0.2.1","ttl":60},
                {"name":"child.lab.example.com.","type":"NS","value":"ns.child.lab.example.com.","ttl":60}
            ]
        }]}"#).unwrap();
        let calls = AtomicUsize::new(0);
        let dispatcher = Dispatcher::new(
            Authority::Static(snapshot),
            Counter(&calls),
            |ingress| ingress.peer.ip() == Ipv4Addr::LOCALHOST,
            1232,
        )
        .unwrap();

        for (peer, allowed) in [("127.0.0.1:53001", true), ("127.0.0.2:53001", false)] {
            for rd in [false, true] {
                let dispatch = async |owner: &str, kind: RecordType| {
                    let ingress = Ingress {
                        proxy_peer: None,
                        listener: "127.0.0.1:53".parse().unwrap(),
                        peer: peer.parse().unwrap(),
                        transport: Transport::Udp,
                        deadline: Instant::now() + Duration::from_secs(2),
                    };
                    let mut msg = Message::new(55, MessageType::Query, OpCode::Query);
                    msg.metadata.recursion_desired = rd;
                    msg.add_query(Query::query(Name::from_ascii(owner).unwrap(), kind));
                    let query = ClientRequest::new(ingress, msg.to_vec().unwrap());
                    let reply =
                        Message::from_vec(&dispatcher.dispatch(query).await.unwrap()).unwrap();
                    assert_eq!(reply.queries, msg.queries);
                    assert_eq!(reply.metadata.recursion_desired, rd);
                    reply
                };

                let local = dispatch("ns.lab.example.com.", RecordType::A).await;
                assert_eq!(local.metadata.recursion_available, allowed);
                assert!(local.metadata.authoritative);
                assert_eq!(local.metadata.response_code, ResponseCode::NoError);
                assert_eq!(local.answers[0].data, RData::A(A::new(192, 0, 2, 1)));

                let negative = dispatch("missing.lab.example.com.", RecordType::A).await;
                assert_eq!(negative.metadata.recursion_available, allowed);
                assert!(negative.metadata.authoritative);
                assert_eq!(negative.metadata.response_code, ResponseCode::NXDomain);
                assert_eq!(negative.authorities[0].record_type(), RecordType::SOA);

                let delegated = "www.child.lab.example.com.";
                let referral = dispatch(delegated, RecordType::A).await;
                assert_eq!(referral.metadata.recursion_available, rd && allowed);
                assert!(!referral.metadata.authoritative && !referral.metadata.truncation);
                assert_eq!(referral.authorities[0].record_type(), RecordType::NS);
                let any = dispatch(delegated, RecordType::ANY).await;
                assert_eq!(any.metadata.recursion_available, rd && allowed);
                assert!(!any.metadata.authoritative && any.metadata.truncation);
                assert_eq!(any.metadata.response_code, ResponseCode::NoError);
                assert_eq!(calls.load(Ordering::Relaxed), 0);

                let control = dispatch(CONTROL, RecordType::A).await;
                assert_eq!(control.metadata.recursion_available, allowed);
                let recurse = allowed && rd;
                assert_eq!(calls.swap(0, Ordering::Relaxed), usize::from(recurse));
                assert_eq!(
                    control.metadata.response_code,
                    if recurse {
                        ResponseCode::NoError
                    } else {
                        ResponseCode::Refused
                    }
                );
            }
        }
    }
}
