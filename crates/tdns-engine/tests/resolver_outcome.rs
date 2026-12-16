use std::time::Duration;

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use hickory_proto::rr::{Name, RecordType};
use serde_json::Value;
use tdns_engine::{Dispatcher, ForwardRoute, Lookup, Resolve, ResolveOutcome};
use tdns_transport::{ClientRequest, Ingress, Transport};
use tdns_wire::datagram::{Datagram, ResponseCode};
use tokio::time::Instant;

struct NoAuthority;

impl Lookup for NoAuthority {
    async fn lookup(&self, _: &Datagram, _: Ingress) -> Option<Datagram> {
        None
    }
}

struct FailedResolver;

impl Resolve for FailedResolver {
    async fn resolve(
        &self,
        _: &Datagram,
        _: Ingress,
        _: Option<ForwardRoute<'_>>,
    ) -> Option<Datagram> {
        None
    }
}

struct DroppingResolver;

impl Resolve for DroppingResolver {
    async fn resolve(
        &self,
        _: &Datagram,
        _: Ingress,
        _: Option<ForwardRoute<'_>>,
    ) -> Option<Datagram> {
        None
    }

    async fn resolve_outcome(
        &self,
        _: &Datagram,
        _: Ingress,
        _: Option<ForwardRoute<'_>>,
    ) -> ResolveOutcome {
        ResolveOutcome::Drop
    }
}

struct WaitingResolver;

impl Resolve for WaitingResolver {
    async fn resolve(
        &self,
        _: &Datagram,
        _: Ingress,
        _: Option<ForwardRoute<'_>>,
    ) -> Option<Datagram> {
        None
    }

    async fn resolve_outcome(
        &self,
        _: &Datagram,
        _: Ingress,
        _: Option<ForwardRoute<'_>>,
    ) -> ResolveOutcome {
        ResolveOutcome::ClientWaitTimedOut
    }
}

fn request(edns: bool) -> ClientRequest {
    let mut query = Message::new(7201, MessageType::Query, OpCode::Query);
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(
        Name::from_ascii("overload.example.").unwrap(),
        RecordType::A,
    ));
    if edns {
        query.set_edns(Edns::new());
    }
    ClientRequest::new(
        Ingress {
            proxy_peer: None,
            listener: "127.0.0.1:53".parse().unwrap(),
            peer: "127.0.0.1:53001".parse().unwrap(),
            transport: Transport::Udp,
            deadline: Instant::now() + Duration::from_secs(1),
        },
        query.to_vec().unwrap(),
    )
}

#[tokio::test]
async fn resolver_capacity_drop_produces_no_packet_while_failure_is_servfail() {
    let dropped = Dispatcher::new(NoAuthority, DroppingResolver, |_| true, 1232).unwrap();
    assert!(dropped.dispatch(request(false)).await.is_none());

    let failed = Dispatcher::new(NoAuthority, FailedResolver, |_| true, 1232).unwrap();
    let wire = failed.dispatch(request(false)).await.unwrap();
    let response = Datagram::decode(&wire).unwrap();
    assert_eq!(response.id(), 7201);
    assert_eq!(response.response_code(), ResponseCode::ServFail);
}

#[tokio::test]
async fn client_wait_timeout_adds_ede_zero_only_for_edns_client() {
    let waiting = Dispatcher::new(NoAuthority, WaitingResolver, |_| true, 1232).unwrap();
    let plain = Message::from_vec(&waiting.dispatch(request(false)).await.unwrap()).unwrap();
    assert_eq!(plain.metadata.response_code, ResponseCode::ServFail);
    assert!(plain.edns.is_none());

    let edns = Message::from_vec(&waiting.dispatch(request(true)).await.unwrap()).unwrap();
    assert_eq!(edns.metadata.response_code, ResponseCode::ServFail);
    let Some(EdnsOption::Unknown(15, data)) = edns
        .edns
        .as_ref()
        .and_then(|edns| edns.options().get(EdnsCode::Unknown(15)))
    else {
        panic!("missing client wait diagnostic");
    };
    let reference: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-sharing-reference.json"
    ))
    .unwrap();
    let expected = &reference["trials"][0]["first"]["ede"][0];
    assert_eq!(
        u64::from(u16::from_be_bytes([data[0], data[1]])),
        expected["code"]
    );
    assert_eq!(std::str::from_utf8(&data[2..]).unwrap(), expected["text"]);

    let failed = Dispatcher::new(NoAuthority, FailedResolver, |_| true, 1232).unwrap();
    let ordinary_failure =
        Message::from_vec(&failed.dispatch(request(true)).await.unwrap()).unwrap();
    assert!(
        ordinary_failure
            .edns
            .as_ref()
            .and_then(|edns| edns.options().get(EdnsCode::Unknown(15)))
            .is_none()
    );
}
