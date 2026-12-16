use std::time::Duration;

use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RecordType};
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

fn request() -> ClientRequest {
    let mut query = Message::new(7201, MessageType::Query, OpCode::Query);
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(
        Name::from_ascii("overload.example.").unwrap(),
        RecordType::A,
    ));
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
    assert!(dropped.dispatch(request()).await.is_none());

    let failed = Dispatcher::new(NoAuthority, FailedResolver, |_| true, 1232).unwrap();
    let wire = failed.dispatch(request()).await.unwrap();
    let response = Datagram::decode(&wire).unwrap();
    assert_eq!(response.id(), 7201);
    assert_eq!(response.response_code(), ResponseCode::ServFail);
}
