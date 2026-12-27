//! Native-route lifecycle ownership. Pools are shared, complete policy identities are not.
use std::{
    collections::HashMap,
    io,
    net::{SocketAddr, SocketAddrV6},
    sync::{Arc, Mutex},
    time::Duration,
};

use hickory_resolver::{
    net::NetError,
    proto::op::{DnsRequest, DnsResponse, MessageType},
};
use tdns_transport::{
    ConnectionBudget, ConnectionPoolSettings, DohEndpoint, DohPool, DotEndpoint, DotPool,
    OutboundSources, TlsTrust, Transport, UpstreamBudget,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::{Instant, timeout_at},
};

use super::super::config::{Mode, Target, invalid};

pub(in super::super) struct Pools {
    budget: Arc<ConnectionBudget>,
    policies: Mutex<HashMap<(Transport, SocketAddr), Option<ConnectionPoolSettings>>>,
    dot: DotPool<()>,
    doh: DohPool<()>,
}
impl Default for Pools {
    fn default() -> Self {
        let budget = Arc::new(ConnectionBudget::default());
        Self {
            dot: DotPool::with_budget(budget.clone()),
            doh: DohPool::with_budget(budget.clone()),
            budget,
            policies: Mutex::default(),
        }
    }
}

impl Pools {
    pub(in super::super) fn connection_budget(&self) -> Arc<ConnectionBudget> {
        self.budget.clone()
    }

    pub(super) fn register(&self, target: &Target) -> io::Result<()> {
        let transport = match target.mode {
            Mode::Tls => Transport::Dot,
            Mode::Https => Transport::Doh2,
            _ => return Ok(()),
        };
        let mut peer = target
            .address
            .ok_or_else(|| invalid("missing encrypted forwarder address"))?;
        if let SocketAddr::V6(v6) = peer
            && let Some(ip) = v6.ip().to_ipv4_mapped()
        {
            peer = (ip, peer.port()).into();
        }
        let mut policies = self.policies.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(previous) = policies.insert((transport, peer), target.connection_pool)
            && previous != target.connection_pool
        {
            return Err(invalid(
                "conflicting native connection_pool policies for one upstream endpoint",
            ));
        }
        Ok(())
    }
}

pub(super) struct Channel {
    pools: Arc<Pools>,
    _upstream: Arc<UpstreamBudget>,
    settings: ConnectionPoolSettings,
    trust: TlsTrust,
    peer: std::net::SocketAddr,
    name: String,
    uri: Option<http::Uri>,
    sources: OutboundSources,
    budget: Duration,
}

impl Channel {
    pub(super) fn new(
        target: &Target,
        config: rustls::ClientConfig,
        pools: Arc<Pools>,
        budget: Duration,
    ) -> io::Result<Self> {
        let peer = target
            .address
            .ok_or_else(|| invalid("missing encrypted forwarder address"))?;
        let name = target
            .tls_name
            .clone()
            .ok_or_else(|| invalid("missing encrypted forwarder TLS name"))?;
        let transport = match target.mode {
            Mode::Tls => Transport::Dot,
            Mode::Https => Transport::Doh2,
            _ => return Err(invalid("invalid encrypted forwarder mode")),
        };
        let settings = target.connection_pool.unwrap_or_default();
        let upstream = pools.budget.upstream(transport, peer, settings)?;
        let sources = match target.source {
            Some(std::net::IpAddr::V4(ip)) => OutboundSources::new(Some(ip), None)?,
            Some(std::net::IpAddr::V6(ip)) => {
                OutboundSources::new(None, Some(SocketAddrV6::new(ip, 0, 0, 0)))?
            }
            None => OutboundSources::default(),
        }
        .including_loopback();
        let uri = (transport == Transport::Doh2)
            .then(|| format!("https://{name}:{}/dns-query", peer.port()).parse())
            .transpose()
            .map_err(|_| invalid("invalid encrypted forwarder URI"))?;
        Ok(Self {
            pools,
            _upstream: upstream,
            settings,
            trust: TlsTrust::from_client_config(config, transport)?,
            peer,
            name,
            uri,
            sources,
            budget,
        })
    }

    pub(super) async fn send(&self, query: DnsRequest) -> Result<DnsResponse, NetError> {
        let deadline = Instant::now() + self.budget;
        let mut wire = query.to_vec()?;
        if !(12..=u16::MAX as usize).contains(&wire.len()) {
            return Err(NetError::from("invalid encrypted DNS request length"));
        }
        if let Some(uri) = &self.uri {
            wire[..2].copy_from_slice(&0u16.to_be_bytes());
            return self
                .pools
                .doh
                .exchange_with_settings(
                    (),
                    DohEndpoint {
                        sources: self.sources,
                        peer: self.peer,
                        name: &self.name,
                        uri,
                        trust: &self.trust,
                    },
                    self.settings,
                    &wire,
                    deadline,
                    |mut reply, age| {
                        let zero = reply.get(..2) == Some(&[0, 0]);
                        if zero {
                            reply[..2].copy_from_slice(&query.metadata.id.to_be_bytes());
                        }
                        let response = if zero {
                            correlated(reply, &query, age)
                        } else {
                            Err(NetError::from("invalid native DoH response ID"))
                        };
                        let accepted = response.is_ok();
                        (response, accepted)
                    },
                )
                .await
                .map_err(NetError::from)?;
        }
        let mut lease = self
            .pools
            .dot
            .checkout_with_settings(
                (),
                DotEndpoint {
                    sources: self.sources,
                    peer: self.peer,
                    name: &self.name,
                    trust: &self.trust,
                },
                self.settings,
                deadline,
            )
            .await?;
        let bytes = timeout_at(deadline, async {
            let stream = lease.stream();
            stream.write_all(&(wire.len() as u16).to_be_bytes()).await?;
            stream.write_all(&wire).await?;
            stream.flush().await?;
            let size = stream.read_u16().await?;
            if size < 12 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid native DoT frame length",
                ));
            }
            let mut reply = vec![0; usize::from(size)];
            stream.read_exact(&mut reply).await?;
            Ok::<_, io::Error>(reply)
        })
        .await
        .map_err(|_| NetError::Timeout)??;
        let response = correlated(bytes, &query, 0)?;
        lease.recycle();
        Ok(response)
    }
}

fn correlated(mut bytes: Vec<u8>, query: &DnsRequest, age: u64) -> Result<DnsResponse, NetError> {
    if age != 0 {
        let mut reply = tdns_wire::datagram::Datagram::decode(&bytes)
            .map_err(|_| NetError::from("invalid native encrypted DNS response"))?;
        reply.age_resource_records(age);
        bytes = reply
            .encode_internal()
            .map_err(|_| NetError::from("invalid aged native DoH response"))?;
    }
    let reply = DnsResponse::from_buffer(bytes)?;
    if reply.metadata.message_type != MessageType::Response
        || reply.metadata.id != query.metadata.id
        || reply.metadata.op_code != query.metadata.op_code
        || reply.queries != query.queries
    {
        return Err(NetError::from("uncorrelated native encrypted DNS response"));
    }
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_resolver::proto::{
        op::{Message, OpCode, Query},
        rr::{Name, RData, Record, RecordType, rdata::A},
    };
    #[test]
    fn s03_pool_lifecycle_002_native_doh_age_preserves_correlation_and_saturates_ttl() {
        let request = DnsRequest::from_query(
            Query::query(
                Name::from_ascii("pool.lab.example.").unwrap(),
                RecordType::A,
            ),
            Default::default(),
        );
        let mut response = Message::response(request.metadata.id, OpCode::Query);
        response.add_query(request.queries[0].clone());
        response.add_answer(Record::from_rdata(
            request.queries[0].name().clone(),
            30,
            RData::A(A([192, 0, 2, 45].into())),
        ));
        for (age, ttl) in [(0, 30), (10, 20), (60, 0), (u64::MAX, 0)] {
            let reply = correlated(response.to_vec().unwrap(), &request, age).unwrap();
            assert_eq!(reply.answers[0].ttl, ttl);
            assert_eq!(reply.metadata.id, request.metadata.id);
            assert_eq!(reply.queries, request.queries);
        }
        let mut bad = response.clone();
        bad.metadata.id ^= 1;
        assert!(correlated(bad.to_vec().unwrap(), &request, 0).is_err());
        let mut bad = response.clone();
        bad.queries.clear();
        assert!(correlated(bad.to_vec().unwrap(), &request, 0).is_err());
        let mut bad = response;
        bad.metadata.op_code = OpCode::Notify;
        assert!(correlated(bad.to_vec().unwrap(), &request, 0).is_err());
    }
}
