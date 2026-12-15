use std::{
    net::Ipv4Addr,
    sync::{Arc, Mutex},
    time::Duration,
};

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RData, Record, RecordType, rdata::A};
use tdns_engine::{Control, Dispatcher, Lookup};
use tdns_testkit::{CallObservation, ZeroCallVerdict, compare_zero_calls};
use tdns_transport::{ClientRequest, Ingress, IngressLimits, Transport, serve_udp};
use tdns_wire::datagram::{Datagram, ResponseCode};
use tokio::{
    net::UdpSocket,
    sync::oneshot,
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

impl Lookup for Resolver {
    async fn lookup(&self, query: &Datagram, _: Ingress) -> Option<Datagram> {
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
    ClientRequest {
        ingress: Ingress {
            proxy_peer: None,
            listener: "127.0.0.1:53".parse().unwrap(),
            peer: "127.0.0.1:53001".parse().unwrap(),
            transport: Transport::Udp,
            deadline: Instant::now() + Duration::from_secs(2),
        },
        payload: packet.to_vec().unwrap(),
    }
}

#[tokio::test]
async fn q009_recursion_entry_and_refusal_are_observed_independently() {
    timeout(Duration::from_secs(3), async {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let listener = socket.local_addr().unwrap();
        let clients = [
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            UdpSocket::bind("127.0.0.2:0").await.unwrap(),
        ];
        let log = Log::default();
        let dispatcher = Arc::new(
            Dispatcher::new(
                Authority(log.clone()),
                Resolver(log.clone()),
                |ingress: Ingress| ingress.peer.ip() == Ipv4Addr::LOCALHOST,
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

        let mut buffer = [0; 512];
        for (case, rd, allowed, expected, calls) in [
            (1, true, true, ResponseCode::NoError, 1),
            (2, false, true, ResponseCode::Refused, 0),
            (3, true, false, ResponseCode::Refused, 0),
            (4, false, false, ResponseCode::Refused, 0),
        ] {
            let client = &clients[usize::from(!allowed)];
            let request = query(case, rd, RecordType::A);
            client
                .send_to(&request.to_vec().unwrap(), listener)
                .await
                .unwrap();
            let (len, peer) = client.recv_from(&mut buffer).await.unwrap();
            assert_eq!(peer, listener);
            let response = Message::from_vec(&buffer[..len]).unwrap();
            assert_eq!(response.metadata.id, case);
            assert_eq!(response.metadata.response_code, expected);
            assert_eq!(response.metadata.recursion_desired, rd);
            assert_eq!(response.metadata.recursion_available, allowed);
            assert!(!response.metadata.authoritative);
            assert_eq!(response.queries, request.queries);
            assert_eq!(response.answers.len(), calls);
            let events = log.lock().unwrap();
            assert!(events.contains(&Event::Authority(case)));
            let observed = events
                .iter()
                .filter(|&&e| e == Event::Resolver(case))
                .count();
            assert_eq!(observed, calls);
            // The test resolver records entry synchronously and never spawns work.
            if expected == ResponseCode::Refused {
                let observation = CallObservation::Complete {
                    calls: observed as u64,
                };
                assert_eq!(
                    compare_zero_calls(Some(observation)),
                    ZeroCallVerdict::Match
                );
            }
        }
        stop.send(()).unwrap();
        task.await.unwrap().unwrap();
        assert_eq!(
            *log.lock().unwrap(),
            [
                Event::Authority(1),
                Event::Resolver(1),
                Event::Authority(2),
                Event::Authority(3),
                Event::Authority(4),
            ]
        );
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
