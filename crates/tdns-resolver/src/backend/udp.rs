//! Native UDP forwarder transport. A correlated TC header can be usable even
//! when its claimed answer section is incomplete; the answer itself never is.

use hickory_resolver::{
    net::NetError,
    proto::op::{DnsRequest, DnsResponse},
};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpSocket, UdpSocket},
    time::timeout,
};

#[derive(Clone, Copy)]
pub(super) struct Connection {
    peer: SocketAddr,
    source: Option<SocketAddr>,
    budget: Duration,
}

impl Connection {
    pub(super) fn new(peer: SocketAddr, source: Option<SocketAddr>, budget: Duration) -> Self {
        Self {
            peer,
            source,
            budget,
        }
    }

    pub(super) async fn send(self, request: DnsRequest) -> Result<DnsResponse, NetError> {
        match timeout(self.budget, self.exchange(request)).await {
            Ok(result) => result,
            Err(_) => Err(NetError::Timeout),
        }
    }

    async fn exchange(self, request: DnsRequest) -> Result<DnsResponse, NetError> {
        let query = request.to_vec().map_err(NetError::from)?;
        let local = self.source.unwrap_or_else(|| {
            if self.peer.is_ipv4() {
                SocketAddr::from(([0, 0, 0, 0], 0))
            } else {
                SocketAddr::from(([0_u16; 8], 0))
            }
        });
        let socket = UdpSocket::bind(local).await?;
        socket.connect(self.peer).await?;
        if socket.send(&query).await? != query.len() {
            return Err(NetError::from("short UDP forwarder send"));
        }
        let mut buffer = vec![0; usize::from(request.max_payload())];
        loop {
            let size = socket.recv(&mut buffer).await?;
            let wire = &buffer[..size];
            if wire.len() < 2 || wire[..2] != query[..2] {
                continue;
            }
            match DnsResponse::from_buffer(wire.to_vec()) {
                Ok(response) if questions_match(&response, &request) => {
                    if response.metadata.truncation {
                        break;
                    }
                    return Ok(response);
                }
                Ok(_) => continue,
                Err(_) if correlated_incomplete_tc(wire, &query) => break,
                Err(_) => continue,
            }
        }
        drop(socket);
        self.tcp_retry(&query, &request).await
    }

    async fn tcp_retry(self, query: &[u8], request: &DnsRequest) -> Result<DnsResponse, NetError> {
        let socket = if self.peer.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        if let Some(source) = self.source {
            socket.bind(source)?;
        }
        socket.set_nodelay(true)?;
        let mut stream = socket.connect(self.peer).await?;
        let length = u16::try_from(query.len())
            .map_err(|_| NetError::from("oversized TCP forwarder query"))?;
        stream.write_all(&length.to_be_bytes()).await?;
        stream.write_all(query).await?;
        let mut prefix = [0; 2];
        stream.read_exact(&mut prefix).await?;
        let length = usize::from(u16::from_be_bytes(prefix));
        if length < 12 {
            return Err(NetError::from("short TCP forwarder response"));
        }
        let mut wire = vec![0; length];
        stream.read_exact(&mut wire).await?;
        let response = DnsResponse::from_buffer(wire).map_err(NetError::from)?;
        if response.metadata.id != request.metadata.id
            || response.metadata.truncation
            || !questions_match(&response, request)
        {
            return Err(NetError::from("invalid TCP forwarder response"));
        }
        Ok(response)
    }
}

fn questions_match(response: &DnsResponse, request: &DnsRequest) -> bool {
    response.metadata.id == request.metadata.id
        && response.metadata.op_code == request.metadata.op_code
        && response.queries.len() == request.queries.len()
        && response
            .queries
            .iter()
            .all(|question| request.queries.contains(question))
        && (!request.options().case_randomization
            || response.queries.iter().all(|question| {
                request.queries.iter().any(|expected| {
                    expected == question && expected.name().eq_case(question.name())
                })
            }))
}

fn question_end(wire: &[u8]) -> Option<usize> {
    if wire.len() < 12 || wire[4..6] != [0, 1] {
        return None;
    }
    let mut end = 12;
    loop {
        let size = usize::from(*wire.get(end)?);
        end += 1;
        if size == 0 {
            break;
        }
        if size > 63 {
            return None;
        }
        end = end.checked_add(size)?;
        if end > wire.len() {
            return None;
        }
    }
    end.checked_add(4).filter(|end| *end <= wire.len())
}

fn correlated_incomplete_tc(wire: &[u8], query: &[u8]) -> bool {
    if wire.len() < 12
        || wire[..2] != query[..2]
        || wire[2] & 0x82 != 0x82
        || wire[2] & 0x78 != query[2] & 0x78
    {
        return false;
    }
    let (Some(answer_end), Some(query_end)) = (question_end(wire), question_end(query)) else {
        return false;
    };
    wire[12..answer_end] == query[12..query_end]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incomplete_tc_requires_correlated_header_and_question() {
        let query = [
            0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 0, 0, 1, 0, 1,
        ];
        let mut answer = query;
        answer[2..4].copy_from_slice(&0x8380_u16.to_be_bytes());
        answer[6..8].copy_from_slice(&1_u16.to_be_bytes());
        assert!(correlated_incomplete_tc(&answer, &query));
        answer[0] ^= 1;
        assert!(!correlated_incomplete_tc(&answer, &query));
        answer[0] ^= 1;
        answer[13] = b'b';
        assert!(!correlated_incomplete_tc(&answer, &query));
        answer[13] = b'a';
        answer[2] &= !0x02;
        assert!(!correlated_incomplete_tc(&answer, &query));
    }
}
