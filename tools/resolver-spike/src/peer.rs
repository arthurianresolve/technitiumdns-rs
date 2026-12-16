use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use hickory_resolver::proto::{
    op::{Edns, Message, MessageType, ResponseCode},
    rr::{
        Name, RData, Record, RecordType,
        rdata::{
            A, SOA,
            opt::{EdnsCode, EdnsOption},
        },
    },
};
use serde::Serialize;
use tokio::net::UdpSocket;

use crate::QUESTION;
use crate::adapter::LookupMode;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Observation {
    pub source: IpAddr,
    pub peer: Ipv4Addr,
    pub question: String,
    pub record_type: String,
}

pub struct HeldQuery {
    pub remote: SocketAddr,
    pub wire: Message,
}

pub struct Peer {
    pub socket: UdpSocket,
    pub ip: Ipv4Addr,
}

impl Peer {
    pub async fn bind(ip: Ipv4Addr) -> io::Result<Self> {
        Ok(Self {
            socket: UdpSocket::bind((ip, 53)).await?,
            ip,
        })
    }

    pub async fn hold_address_query(&self, seen: &mut Vec<Observation>) -> io::Result<HeldQuery> {
        self.hold_query(seen, LookupMode::Iterative).await
    }

    pub async fn hold_forwarded_query(&self, seen: &mut Vec<Observation>) -> io::Result<HeldQuery> {
        self.hold_query(seen, LookupMode::Forwarding).await
    }

    pub async fn hold_forwarded_name(
        &self,
        seen: &mut Vec<Observation>,
        name: &Name,
    ) -> io::Result<HeldQuery> {
        self.hold_query_for(seen, LookupMode::Forwarding, &name.to_ascii())
            .await
    }

    pub async fn hold_forwarded_any(&self, seen: &mut Vec<Observation>) -> io::Result<HeldQuery> {
        self.hold_query_for(seen, LookupMode::Forwarding, "").await
    }

    pub(crate) async fn hold_query(
        &self,
        seen: &mut Vec<Observation>,
        mode: LookupMode,
    ) -> io::Result<HeldQuery> {
        self.hold_query_for(seen, mode, QUESTION).await
    }

    async fn hold_query_for(
        &self,
        seen: &mut Vec<Observation>,
        mode: LookupMode,
        expected: &str,
    ) -> io::Result<HeldQuery> {
        let forwarding = mode == LookupMode::Forwarding;
        let mut buf = [0; 4096];
        loop {
            let (length, remote) = self.socket.recv_from(&mut buf).await?;
            let wire = Message::from_vec(&buf[..length]).map_err(io::Error::other)?;
            let [query] = wire.queries.as_slice() else {
                return Err(io::Error::other("peer expected one question"));
            };
            let name = query.name().to_ascii();
            eprintln!(
                "peer {} received {} {} from {remote} (DNS ID {})",
                self.ip,
                query.name(),
                query.query_type(),
                wire.metadata.id
            );
            if wire.metadata.message_type != MessageType::Query
                || wire.metadata.recursion_desired != forwarding
                || wire
                    .edns
                    .as_ref()
                    .is_some_and(|edns| edns.options().get(EdnsCode::Subnet).is_some())
            {
                return Err(io::Error::other(
                    "peer received an unexpected packet or public ECS",
                ));
            }
            seen.push(Observation {
                source: remote.ip(),
                peer: self.ip,
                question: name.clone(),
                record_type: query.query_type().to_string(),
            });
            let kind = query.query_type();
            let request = HeldQuery { remote, wire };
            match kind {
                RecordType::A if expected.is_empty() || name == expected => return Ok(request),
                RecordType::NS
                    if !forwarding
                        && matches!(name.as_str(), "com." | "example.com." | QUESTION) =>
                {
                    let mut reply = response(&request);
                    reply.add_authority(Record::from_rdata(
                        Name::root(),
                        60,
                        RData::SOA(SOA::new(
                            Name::from_ascii("ns.").unwrap(),
                            Name::from_ascii("hostmaster.").unwrap(),
                            1,
                            60,
                            60,
                            600,
                            60,
                        )),
                    ));
                    self.send(&request, &reply).await?;
                }
                _ => return Err(io::Error::other("peer received an unexpected question")),
            }
        }
    }

    pub async fn release(&self, request: &HeldQuery, answer: Ipv4Addr) -> io::Result<()> {
        self.release_with_ttl(request, answer, 60).await
    }

    pub async fn release_with_ttl(
        &self,
        request: &HeldQuery,
        answer: Ipv4Addr,
        ttl: u32,
    ) -> io::Result<()> {
        eprintln!(
            "peer {} releasing {answer} to {} (DNS ID {})",
            self.ip, request.remote, request.wire.metadata.id
        );
        let mut reply = response(request);
        reply.add_answer(Record::from_rdata(
            request.wire.queries[0].name().clone(),
            ttl,
            RData::A(A(answer)),
        ));
        self.send(request, &reply).await
    }

    pub async fn fail(&self, request: &HeldQuery) -> io::Result<()> {
        let mut reply = response(request);
        reply.metadata.response_code = ResponseCode::ServFail;
        self.send(request, &reply).await
    }

    pub async fn release_negative(
        &self,
        request: &HeldQuery,
        code: ResponseCode,
        soa: Record<SOA>,
    ) -> io::Result<()> {
        let mut reply = response(request);
        reply.metadata.response_code = code;
        reply.add_authority(soa.into_record_of_rdata());
        self.send(request, &reply).await
    }

    pub async fn release_diagnostic(
        &self,
        request: &HeldQuery,
        code: ResponseCode,
        address: Option<Ipv4Addr>,
        negative_ttl: Option<u32>,
    ) -> io::Result<()> {
        if request.wire.edns.is_none() {
            return Err(io::Error::other("diagnostic query did not offer EDNS"));
        }
        let mut reply = response(request);
        reply.metadata.response_code = code;
        if let Some(address) = address {
            reply.add_answer(Record::from_rdata(
                request.wire.queries[0].name().clone(),
                60,
                RData::A(A(address)),
            ));
        } else if let Some(minimum) = negative_ttl {
            reply.add_authority(Record::from_rdata(
                Name::from_ascii("example.com.").unwrap(),
                60,
                RData::SOA(SOA::new(
                    Name::from_ascii("ns.example.com.").unwrap(),
                    Name::from_ascii("hostmaster.example.com.").unwrap(),
                    1,
                    60,
                    60,
                    600,
                    minimum,
                )),
            ));
        }
        let mut edns = Edns::new();
        edns.options_mut()
            .insert(EdnsOption::Unknown(15, vec![0, 0]));
        reply.set_edns(edns);
        self.send(request, &reply).await
    }

    async fn send(&self, request: &HeldQuery, reply: &Message) -> io::Result<()> {
        self.socket
            .send_to(&reply.to_vec().map_err(io::Error::other)?, request.remote)
            .await?;
        Ok(())
    }
}

fn response(request: &HeldQuery) -> Message {
    let mut reply = Message::response(request.wire.metadata.id, request.wire.metadata.op_code);
    let forwarded = request.wire.metadata.recursion_desired;
    reply.metadata.authoritative = !forwarded;
    reply.metadata.recursion_desired = forwarded;
    reply.metadata.recursion_available = forwarded;
    reply.add_query(request.wire.queries[0].clone());
    reply
}
