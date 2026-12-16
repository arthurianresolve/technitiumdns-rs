use std::io;
use std::net::Ipv4Addr;
use std::time::Duration;

use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::{
    op::{Message, Query, ResponseCode},
    rr::{
        Name, RData, RecordType,
        rdata::opt::{EdnsCode, EdnsOption},
    },
};
use serde::Serialize;
use tokio::time::{sleep, timeout};

use crate::peer::{Observation, Peer};
use crate::{
    Adapter, Backend, FIRST_ANSWER, LOOKUP_BOUND, QUESTION, QUIET_WINDOW, ROUTES, SECOND_ANSWER,
    require,
};

const SHORT_NEGATIVE_TTL: u32 = 2;

#[derive(Serialize)]
pub struct Report {
    backend: Backend,
    outcomes: Vec<Trial>,
}

#[derive(Serialize)]
struct Trial {
    name: &'static str,
    cold: Observed,
    repeated: Observed,
    #[serde(skip_serializing_if = "Option::is_none")]
    recovered: Option<Observed>,
}

#[derive(Serialize)]
struct Observed {
    reply: Reply,
    peer_queries: Vec<Observation>,
}

#[derive(Serialize)]
struct Reply {
    code: u16,
    address: Option<Ipv4Addr>,
    negative_ttl: Option<u32>,
    ede: Option<u16>,
    authenticated_data: Option<bool>,
    representation: &'static str,
}

pub async fn run(backend: Backend) -> io::Result<Report> {
    let peer = Peer::bind(ROUTES[1].peer).await?;
    let query = Query::query(Name::from_ascii(QUESTION).unwrap(), RecordType::A);
    let mut outcomes = Vec::new();
    for (name, code, address, negative_ttl) in [
        ("positive", ResponseCode::NoError, Some(FIRST_ANSWER), None),
        ("nxdomain", ResponseCode::NXDomain, None, Some(40)),
        (
            "nxdomain_expiry",
            ResponseCode::NXDomain,
            None,
            Some(SHORT_NEGATIVE_TTL),
        ),
        ("nodata", ResponseCode::NoError, None, Some(40)),
        ("servfail", ResponseCode::ServFail, None, None),
    ] {
        let adapter = Adapter::forwarding(backend, ROUTES[1])?;
        let cold = observe(&adapter, &peer, &query, code, address, negative_ttl).await?;
        require(
            !cold.peer_queries.is_empty(),
            "cold outcome did not reach its peer",
        )?;
        let repeated = observe(&adapter, &peer, &query, code, address, negative_ttl).await?;
        if code == ResponseCode::ServFail {
            require(
                !repeated.peer_queries.is_empty(),
                "SERVFAIL was served without a retry",
            )?;
        }
        if name == "nxdomain_expiry" {
            sleep(Duration::from_secs(u64::from(SHORT_NEGATIVE_TTL))).await;
        }
        let recovered = if name == "nxdomain_expiry" || code == ResponseCode::ServFail {
            let recovered = observe(
                &adapter,
                &peer,
                &query,
                ResponseCode::NoError,
                Some(SECOND_ANSWER),
                None,
            )
            .await
            .map_err(|error| io::Error::other(format!("{name} recovery: {error}")))?;
            require(
                !recovered.peer_queries.is_empty(),
                "failure recovery did not reach its peer",
            )?;
            Some(recovered)
        } else {
            None
        };
        outcomes.push(Trial {
            name,
            cold,
            repeated,
            recovered,
        });
    }
    Ok(Report { backend, outcomes })
}

async fn observe(
    adapter: &Adapter,
    peer: &Peer,
    query: &Query,
    code: ResponseCode,
    address: Option<Ipv4Addr>,
    negative_ttl: Option<u32>,
) -> io::Result<Observed> {
    let mut peer_queries = Vec::new();
    let lookup = timeout(LOOKUP_BOUND, adapter.lookup_message(query.clone()));
    tokio::pin!(lookup);
    let result = loop {
        tokio::select! {
            biased;
            request = peer.hold_forwarded_query(&mut peer_queries) => {
                let request = request?;
                require(request.remote.ip() == ROUTES[1].source, "forwarded diagnostic used the wrong source")?;
                peer.release_diagnostic(&request, code, address, negative_ttl).await?;
            }
            result = &mut lookup => break result?,
        }
    };
    let reply = match result {
        Ok(wire) => decode(wire)?,
        Err(error) => match error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<NetError>())
        {
            Some(NetError::Dns(DnsError::NoRecordsFound(negative))) => {
                require(
                    negative.query.as_ref() == query,
                    "typed negative answer mismatched the question",
                )?;
                Reply {
                    code: negative.response_code.into(),
                    address: None,
                    negative_ttl: negative.negative_ttl,
                    ede: None,
                    authenticated_data: None,
                    representation: "no_records_error",
                }
            }
            Some(NetError::Dns(DnsError::ResponseCode(code))) => Reply {
                code: (*code).into(),
                address: None,
                negative_ttl: None,
                ede: None,
                authenticated_data: None,
                representation: "response_code_error",
            },
            _ => return Err(error),
        },
    };
    require(
        reply.code == u16::from(code) && reply.address == address,
        "forwarded outcome differs from the peer reply",
    )?;
    require(
        reply.negative_ttl == negative_ttl,
        "forwarded negative TTL differs from the fixture",
    )?;
    let mut buf = [0; 4096];
    if let Ok(packet) = timeout(QUIET_WINDOW, peer.socket.recv_from(&mut buf)).await {
        packet?;
        return Err(io::Error::other(
            "forwarder sent more requests after its outcome",
        ));
    }
    Ok(Observed {
        reply,
        peer_queries,
    })
}

fn decode(wire: Message) -> io::Result<Reply> {
    let address = match wire.answers.as_slice() {
        [] => None,
        [answer] => match &answer.data {
            RData::A(address) => Some(address.0),
            _ => return Err(io::Error::other("forwarding peer sent another answer type")),
        },
        _ => return Err(io::Error::other("forwarding peer sent excess answers")),
    };
    let negative_ttl = wire
        .authorities
        .iter()
        .find_map(|record| match &record.data {
            RData::SOA(soa) => Some(record.ttl.min(soa.minimum)),
            _ => None,
        });
    let ede = match wire
        .edns
        .as_ref()
        .and_then(|edns| edns.options().get(EdnsCode::Unknown(15)))
    {
        Some(EdnsOption::Unknown(15, bytes)) if bytes.len() == 2 => {
            Some(u16::from_be_bytes([bytes[0], bytes[1]]))
        }
        None => None,
        _ => {
            return Err(io::Error::other(
                "forwarding peer sent an unexpected EDE option",
            ));
        }
    };
    Ok(Reply {
        code: wire.metadata.response_code.into(),
        address,
        negative_ttl,
        ede,
        authenticated_data: Some(wire.metadata.authentic_data),
        representation: "message",
    })
}
