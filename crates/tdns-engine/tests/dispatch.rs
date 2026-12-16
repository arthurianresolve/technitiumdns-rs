use std::{
    net::Ipv4Addr,
    sync::{Arc, Mutex},
    time::Duration,
};

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RData, Record, RecordType, rdata::A};
use tdns_engine::{Control, Dispatcher, ForwardRoute, Lookup, Resolve};
use tdns_testkit::{CallObservation, ZeroCallVerdict, compare_zero_calls};
use tdns_transport::{ClientRequest, Ingress, IngressLimits, Transport, serve_udp};
use tdns_wire::datagram::{Datagram, ResponseCode};
use tokio::{
    net::UdpSocket,
    sync::{Notify, oneshot},
    time::{Instant, timeout},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Event {
    Controller(u16, u8),
    Authority(u16),
    Resolver(u16),
    Post(u16, u8),
}

type Log = Arc<Mutex<Vec<Event>>>;

struct Authority(Log);
struct Resolver(Log);

impl Lookup for Authority {
    async fn lookup(&self, query: &Datagram, _: Ingress) -> Option<Datagram> {
        self.0.lock().unwrap().push(Event::Authority(query.id()));
        None
    }
}

impl Resolve for Resolver {
    async fn resolve(
        &self,
        query: &Datagram,
        _: Ingress,
        route: Option<ForwardRoute<'_>>,
    ) -> Option<Datagram> {
        assert!(route.is_none());
        self.0.lock().unwrap().push(Event::Resolver(query.id()));
        let mut response = Message::from_vec(
            &query
                .reply(ResponseCode::NoError, true, 1232)
                .encode_public()
                .unwrap(),
        )
        .unwrap();
        response.add_answer(Record::from_rdata(
            response.queries[0].name.clone(),
            90,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 19))),
        ));
        Some(Datagram::decode(&response.to_vec().unwrap()).unwrap())
    }
}

fn query(id: u16, rd: bool, kind: RecordType) -> Message {
    let mut query = Message::new(id, MessageType::Query, OpCode::Query);
    query.metadata.recursion_desired = rd;
    query.add_query(Query::query(
        Name::from_ascii("lab.example.com.").unwrap(),
        kind,
    ));
    query
}

fn request(packet: &Message) -> ClientRequest {
    ClientRequest::new(
        Ingress {
            proxy_peer: None,
            listener: "127.0.0.1:53".parse().unwrap(),
            peer: "127.0.0.1:53001".parse().unwrap(),
            transport: Transport::Udp,
            deadline: Instant::now() + Duration::from_secs(2),
        },
        packet.to_vec().unwrap(),
    )
}

async fn q009_dispatch(case: u16, rd: bool, allowed: bool, expected: ResponseCode, calls: u64) {
    timeout(Duration::from_secs(3), async {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let listener = socket.local_addr().unwrap();
        let client_addr = if allowed {
            "127.0.0.1:0"
        } else {
            "127.0.0.2:0"
        };
        let client = UdpSocket::bind(client_addr).await.unwrap();
        let log = Log::default();
        let permissions = Arc::new(Mutex::new(Vec::new()));
        let observed_permissions = permissions.clone();
        let dispatcher = Arc::new(
            Dispatcher::new(
                Authority(log.clone()),
                Resolver(log.clone()),
                move |ingress: Ingress| {
                    let allowed = ingress.peer.ip() == Ipv4Addr::LOCALHOST;
                    observed_permissions
                        .lock()
                        .unwrap()
                        .push((ingress.peer, allowed));
                    allowed
                },
                1232,
            )
            .unwrap(),
        );
        let (stop, wait) = oneshot::channel();
        let task = tokio::spawn(serve_udp(
            socket,
            IngressLimits::default(),
            move |r| {
                let dispatcher = dispatcher.clone();
                async move { dispatcher.dispatch(r).await }
            },
            async {
                let _ = wait.await;
            },
        ));

        let sent = query(case, rd, RecordType::A);
        client
            .send_to(&sent.to_vec().unwrap(), listener)
            .await
            .unwrap();
        let mut buffer = [0; 512];
        let (len, peer) = client.recv_from(&mut buffer).await.unwrap();
        assert_eq!(peer, listener);
        let response = Message::from_vec(&buffer[..len]).unwrap();
        assert_eq!(response.metadata.id, case);
        assert_eq!(response.metadata.response_code, expected);
        assert_eq!(response.metadata.recursion_desired, rd);
        assert_eq!(response.metadata.recursion_available, allowed);
        assert!(!response.metadata.authoritative);
        assert_eq!(response.queries, sent.queries);
        assert_eq!(response.answers.len() as u64, calls);
        stop.send(()).unwrap();
        task.await.unwrap().unwrap();

        // The resolver records entry synchronously and never spawns additional work.
        let events = log.lock().unwrap();
        let observed = events
            .iter()
            .filter(|&&e| e == Event::Resolver(case))
            .count() as u64;
        assert_eq!(events[0], Event::Authority(case));
        assert_eq!(events.len() as u64, 1 + observed);
        assert_eq!(observed, calls);
        let observation = CallObservation::Complete { calls: observed };
        let expected_verdict = if calls == 0 {
            ZeroCallVerdict::Match
        } else {
            ZeroCallVerdict::CallsObserved(calls)
        };
        assert_eq!(compare_zero_calls(Some(observation)), expected_verdict);
        let permissions = permissions.lock().unwrap();
        assert_eq!(*permissions, [(client.local_addr().unwrap(), allowed)]);
        let (client, policy_result) = permissions[0];
        println!(
            "recursion-observation {} {} {} {} {} {}",
            response.metadata.id,
            client.ip(),
            sent.metadata.recursion_desired,
            policy_result,
            response.metadata.response_code.low(),
            observed,
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn q009_001_rd_and_permission_enter_the_resolver() {
    q009_dispatch(1, true, true, ResponseCode::NoError, 1).await;
}

#[tokio::test]
async fn q009_002_permission_without_rd_refuses() {
    q009_dispatch(2, false, true, ResponseCode::Refused, 0).await;
}

#[tokio::test]
async fn q009_003_rd_without_permission_refuses() {
    q009_dispatch(3, true, false, ResponseCode::Refused, 0).await;
}

#[tokio::test]
async fn q009_004_no_rd_or_permission_refuses() {
    q009_dispatch(4, false, false, ResponseCode::Refused, 0).await;
}

#[tokio::test]
async fn non_recursive_referral_clears_ra_while_local_answer_keeps_it() {
    use tdns_authority::{LookupResult, Snapshot};

    struct Zones(Snapshot);

    impl Lookup for Zones {
        async fn lookup(&self, query: &Datagram, _: Ingress) -> Option<Datagram> {
            self.0.answer(query)
        }

        async fn lookup_route(
            &self,
            query: &Datagram,
            _: Ingress,
            available: bool,
        ) -> LookupResult {
            self.0.lookup(query, available)
        }
    }

    // S06-DELEG-002. Both queries come from the same recursion-eligible peer.
    let zones = Snapshot::parse(
        br#"{"generation":1,"zones":[{
        "origin":"example.com.","primary":"ns.example.com.","serial":1,
        "records":[{"name":"lab.example.com.","type":"NS","value":"ns.lab.example.com.","ttl":60}]
    }]}"#,
    )
    .unwrap();
    let log = Log::default();
    let dispatcher = Dispatcher::new(Zones(zones), Resolver(log.clone()), |_| true, 1232).unwrap();
    let referral = query(1, false, RecordType::A);
    let mut local = query(2, false, RecordType::SOA);
    local.queries[0].name = Name::from_ascii("example.com.").unwrap();
    for (input, authoritative) in [(referral, false), (local, true)] {
        let response = dispatcher.dispatch(request(&input)).await.unwrap();
        let msg = Message::from_vec(&response).unwrap();
        assert_eq!(msg.metadata.response_code, ResponseCode::NoError);
        assert_eq!(msg.metadata.authoritative, authoritative);
        assert_eq!(msg.metadata.recursion_available, authoritative);
        if authoritative {
            assert_eq!(msg.answers[0].record_type(), RecordType::SOA);
        } else {
            assert_eq!(msg.authorities[0].record_type(), RecordType::NS);
        }
    }
    assert!(log.lock().unwrap().is_empty());
}

#[tokio::test]
async fn q009_interrupted_or_missing_observation_cannot_certify_refused_reply() {
    struct GatedMiss {
        entered: Arc<Notify>,
        release: Arc<Notify>,
    }

    impl Lookup for GatedMiss {
        async fn lookup(&self, _: &Datagram, _: Ingress) -> Option<Datagram> {
            self.entered.notify_one();
            self.release.notified().await;
            None
        }
    }

    timeout(Duration::from_secs(3), async {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let listener = socket.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let log = Log::default();
        let dispatcher = Arc::new(
            Dispatcher::new(
                GatedMiss {
                    entered: entered.clone(),
                    release: release.clone(),
                },
                Resolver(log.clone()),
                |_| true,
                1232,
            )
            .unwrap(),
        );
        let (stop, wait) = oneshot::channel();
        let task = tokio::spawn(serve_udp(
            socket,
            IngressLimits::default(),
            move |r| {
                let dispatcher = dispatcher.clone();
                async move { dispatcher.dispatch(r).await }
            },
            async {
                let _ = wait.await;
            },
        ));

        let sent = query(51, false, RecordType::A);
        client
            .send_to(&sent.to_vec().unwrap(), listener)
            .await
            .unwrap();
        entered.notified().await;
        let interrupted = CallObservation::Interrupted {
            calls: log.lock().unwrap().len() as u64,
        };
        assert_eq!(interrupted, CallObservation::Interrupted { calls: 0 });
        release.notify_one();

        let mut buffer = [0; 512];
        let (len, peer) = client.recv_from(&mut buffer).await.unwrap();
        let reply = Message::from_vec(&buffer[..len]).unwrap();
        assert_eq!(peer, listener);
        assert_eq!(reply.metadata.id, sent.metadata.id);
        assert_eq!(reply.metadata.response_code, ResponseCode::Refused);
        assert_eq!(reply.queries, sent.queries);
        assert_eq!(
            compare_zero_calls(Some(interrupted)),
            ZeroCallVerdict::Incomplete
        );
        assert_eq!(compare_zero_calls(None), ZeroCallVerdict::Missing);

        stop.send(()).unwrap();
        task.await.unwrap().unwrap();
        assert!(log.lock().unwrap().is_empty());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn controllers_short_circuit_and_postprocessors_run_in_registration_order() {
    let log = Log::default();
    let mut dispatcher = Dispatcher::new(
        Authority(log.clone()),
        Resolver(log.clone()),
        |_| true,
        1232,
    )
    .unwrap();
    for index in 1..=3 {
        let log = log.clone();
        dispatcher.add_controller(move |q, _| {
            log.lock().unwrap().push(Event::Controller(q.id(), index));
            match (q.id(), index) {
                (2, 2) => Control::Refuse,
                (3, 1) => Control::Drop,
                _ => Control::Continue,
            }
        });
    }
    for index in 1..=2 {
        let log = log.clone();
        dispatcher.add_postprocessor(move |q, _, response| {
            log.lock().unwrap().push(Event::Post(q.id(), index));
            Some(response)
        });
    }
    let bytes = dispatcher
        .dispatch(request(&query(1, true, RecordType::A)))
        .await
        .unwrap();
    assert_eq!(
        Message::from_vec(&bytes).unwrap().metadata.response_code,
        ResponseCode::NoError
    );
    let bytes = dispatcher
        .dispatch(request(&query(2, true, RecordType::A)))
        .await
        .unwrap();
    assert_eq!(
        Message::from_vec(&bytes).unwrap().metadata.response_code,
        ResponseCode::Refused
    );
    assert!(
        dispatcher
            .dispatch(request(&query(3, true, RecordType::A)))
            .await
            .is_none()
    );
    assert_eq!(
        *log.lock().unwrap(),
        [
            Event::Controller(1, 1),
            Event::Controller(1, 2),
            Event::Controller(1, 3),
            Event::Authority(1),
            Event::Resolver(1),
            Event::Post(1, 1),
            Event::Post(1, 2),
            Event::Controller(2, 1),
            Event::Controller(2, 2),
            Event::Controller(3, 1),
        ]
    );
}

#[tokio::test]
async fn malformed_and_unsupported_requests_cannot_enter_lookup() {
    let log = Log::default();
    let dispatcher = Dispatcher::new(
        Authority(log.clone()),
        Resolver(log.clone()),
        |_| true,
        1232,
    )
    .unwrap();
    let mut badvers = query(8, true, RecordType::A);
    let mut edns = Edns::new();
    edns.set_version(1);
    badvers.edns = Some(edns);
    let mut no_question = query(9, true, RecordType::A);
    no_question.queries.clear();
    let tsig_question = query(10, true, RecordType::TSIG);
    let mut not_request = query(12, true, RecordType::A);
    not_request.metadata.message_type = MessageType::Response;
    for (message, code) in [
        (badvers, ResponseCode::BADVERS),
        (no_question, ResponseCode::FormErr),
        (tsig_question, ResponseCode::FormErr),
    ] {
        let bytes = dispatcher.dispatch(request(&message)).await.unwrap();
        let result = Message::from_vec(&bytes).unwrap();
        assert_eq!(result.metadata.id, message.metadata.id);
        assert_eq!(u16::from(result.metadata.response_code), u16::from(code));
    }
    assert!(dispatcher.dispatch(request(&not_request)).await.is_none());

    let mut broken = request(&query(11, true, RecordType::A));
    broken.payload.truncate(13);
    let bytes = dispatcher.dispatch(broken).await.unwrap();
    let result = Message::from_vec(&bytes).unwrap();
    assert_eq!(result.metadata.id, 11);
    assert_eq!(result.metadata.response_code, ResponseCode::FormErr);
    assert!(result.queries.is_empty());
    assert!(log.lock().unwrap().is_empty());
}

#[tokio::test]
async fn client_edns_is_applied_after_postprocessing() {
    let log = Log::default();
    let mut dispatcher =
        Dispatcher::new(Authority(log.clone()), Resolver(log), |_| true, 1232).unwrap();
    dispatcher.add_postprocessor(|request, _, response| {
        let mut message = Message::from_vec(&response.encode_public().unwrap()).unwrap();
        message.edns = match request.id() {
            1 => Some(Edns::new()),
            2 => None,
            _ => message.edns,
        };
        Datagram::decode(&message.to_vec().unwrap()).ok()
    });

    for transport in [Transport::Udp, Transport::Tcp] {
        for (id, advertises_edns) in [(1, false), (2, true), (3, true)] {
            let mut query = query(id, true, RecordType::A);
            query.edns = advertises_edns.then(Edns::new);
            let mut packet = request(&query);
            packet.ingress.transport = transport;
            let response = dispatcher.dispatch(packet).await.unwrap();
            let response = Message::from_vec(&response).unwrap();
            assert_eq!(
                response.edns.as_ref().map(Edns::max_payload),
                advertises_edns.then_some(1232)
            );
            assert_eq!(response.queries, query.queries);
            assert_eq!(response.answers.len(), 1);
        }
    }
}
