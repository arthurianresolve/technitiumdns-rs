//! Native UDP forwarder transport. A correlated TC header can be usable even
//! when its claimed answer section is incomplete; the answer itself never is.

use crate::native_sockets::Monitor;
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

    pub(super) async fn send(
        self,
        request: DnsRequest,
        sockets: Monitor,
    ) -> Result<DnsResponse, NetError> {
        match timeout(self.budget, self.exchange(request, &sockets)).await {
            Ok(result) => result,
            Err(_) => Err(NetError::Timeout),
        }
    }

    async fn exchange(
        self,
        request: DnsRequest,
        sockets: &Monitor,
    ) -> Result<DnsResponse, NetError> {
        let query = request.to_vec().map_err(NetError::from)?;
        let local = self.source.unwrap_or_else(|| {
            if self.peer.is_ipv4() {
                SocketAddr::from(([0, 0, 0, 0], 0))
            } else {
                SocketAddr::from(([0_u16; 8], 0))
            }
        });
        let socket = sockets.udp(UdpSocket::bind(local).await?);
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
        self.tcp_retry(&query, &request, sockets).await
    }

    async fn tcp_retry(
        self,
        query: &[u8],
        request: &DnsRequest,
        sockets: &Monitor,
    ) -> Result<DnsResponse, NetError> {
        let mut stream = sockets
            .connect(async {
                let socket = if self.peer.is_ipv4() {
                    TcpSocket::new_v4()?
                } else {
                    TcpSocket::new_v6()?
                };
                if let Some(source) = self.source {
                    socket.bind(source)?;
                }
                socket.set_nodelay(true)?;
                socket.connect(self.peer).await
            })
            .await?;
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
    use crate::native_sockets::{Monitor, NativeSocketSnapshot};
    use hickory_resolver::proto::{
        op::{DnsRequestOptions, Message, OpCode, Query},
        rr::{Name, RData, Record, RecordType, rdata::A},
    };
    use tokio::net::TcpListener;

    fn ownership_query() -> DnsRequest {
        DnsRequest::from_query(
            Query::query(
                Name::from_ascii("owners.resource.fixture.example.com.").unwrap(),
                RecordType::A,
            ),
            DnsRequestOptions::default(),
        )
    }

    #[test]
    fn s01_resource_001_native_quiescence_zero_vector() {
        assert!(NativeSocketSnapshot::default().quiescent());
    }

    #[test]
    fn s01_resource_001_native_quiescence_udp_owner() {
        assert!(
            !NativeSocketSnapshot {
                udp_sockets: 1,
                ..Default::default()
            }
            .quiescent()
        );
    }

    #[test]
    fn s01_resource_001_native_quiescence_tcp_owner() {
        assert!(
            !NativeSocketSnapshot {
                tcp_streams: 1,
                ..Default::default()
            }
            .quiescent()
        );
    }

    #[test]
    fn s01_resource_001_native_quiescence_connecting_owner() {
        assert!(
            !NativeSocketSnapshot {
                tcp_connecting: 1,
                ..Default::default()
            }
            .quiescent()
        );
    }

    async fn accept_held_tcp_retry(
        tcp: TcpListener,
        udp: UdpSocket,
        monitor: Monitor,
    ) -> tokio::net::TcpStream {
        let mut wire = [0; 2048];
        let (size, from) = udp.recv_from(&mut wire).await.unwrap();
        let request = Message::from_vec(&wire[..size]).unwrap();
        assert_eq!(
            monitor.snapshot(),
            NativeSocketSnapshot {
                udp_sockets: 1,
                ..Default::default()
            }
        );

        let mut truncated = Message::response(request.metadata.id, OpCode::Query);
        truncated.add_query(request.queries[0].clone());
        truncated.metadata.truncation = true;
        udp.send_to(&truncated.to_vec().unwrap(), from)
            .await
            .unwrap();

        let (mut stream, _) = timeout(Duration::from_secs(2), tcp.accept())
            .await
            .expect("truncated UDP reply did not trigger a TCP connection")
            .unwrap();
        let size = stream.read_u16().await.unwrap();
        let mut retry = vec![0; usize::from(size)];
        stream.read_exact(&mut retry).await.unwrap();
        let retry = Message::from_vec(&retry).unwrap();
        assert_eq!(retry.queries, request.queries);
        assert_eq!(
            monitor.snapshot(),
            NativeSocketSnapshot {
                tcp_streams: 1,
                ..Default::default()
            }
        );
        stream
    }

    #[tokio::test]
    async fn s01_resource_001_cancelled_native_udp_releases_socket_ownership() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let monitor = Monitor::default();
        let mut lookup = Box::pin(
            Connection::new(peer.local_addr().unwrap(), None, Duration::from_secs(2))
                .send(ownership_query(), monitor.clone()),
        );
        let mut wire = [0; 2048];
        timeout(Duration::from_secs(2), async {
            tokio::select! {
                result = peer.recv_from(&mut wire) => { result.unwrap(); }
                result = &mut lookup => panic!("lookup ended before held peer reply: {result:?}"),
            }
        })
        .await
        .unwrap();
        assert_eq!(
            monitor.snapshot(),
            NativeSocketSnapshot {
                udp_sockets: 1,
                ..Default::default()
            }
        );
        drop(lookup);
        assert!(monitor.snapshot().quiescent());
    }

    #[tokio::test]
    async fn s01_resource_001_native_tc_retry_replaces_udp_ownership_with_tcp() {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let udp = UdpSocket::bind(tcp.local_addr().unwrap()).await.unwrap();
        let monitor = Monitor::default();
        let expected = ownership_query();
        let lookup = Connection::new(tcp.local_addr().unwrap(), None, Duration::from_secs(2))
            .send(expected.clone(), monitor.clone());
        let peer = async {
            let mut wire = [0; 2048];
            let (size, from) = udp.recv_from(&mut wire).await.unwrap();
            let request = Message::from_vec(&wire[..size]).unwrap();
            assert_eq!(monitor.snapshot().udp_sockets, 1);
            let mut truncated = Message::response(request.metadata.id, OpCode::Query);
            truncated.add_query(request.queries[0].clone());
            truncated.metadata.truncation = true;
            let truncated = truncated.to_vec().unwrap();
            let decoded = DnsResponse::from_buffer(truncated.clone()).unwrap();
            assert_eq!(
                decoded.metadata.id, expected.metadata.id,
                "fixture response ID"
            );
            assert_eq!(
                decoded.metadata.op_code, expected.metadata.op_code,
                "fixture opcode"
            );
            assert_eq!(decoded.queries, expected.queries, "fixture question");
            udp.send_to(&truncated, from).await.unwrap();
            let (mut stream, _) = timeout(Duration::from_secs(2), tcp.accept())
                .await
                .expect("truncated UDP reply did not trigger a TCP connection")
                .unwrap();
            let size = stream.read_u16().await.unwrap();
            let mut retry = vec![0; usize::from(size)];
            stream.read_exact(&mut retry).await.unwrap();
            let retry = Message::from_vec(&retry).unwrap();
            assert_eq!(retry.queries, request.queries);
            assert_eq!(
                monitor.snapshot(),
                NativeSocketSnapshot {
                    tcp_streams: 1,
                    ..Default::default()
                }
            );
            let mut answer = Message::response(retry.metadata.id, OpCode::Query);
            answer.add_query(retry.queries[0].clone());
            answer.add_answer(Record::from_rdata(
                retry.queries[0].name().clone(),
                60,
                RData::A(A([192, 0, 2, 41].into())),
            ));
            let bytes = answer.to_vec().unwrap();
            stream
                .write_u16(u16::try_from(bytes.len()).unwrap())
                .await
                .unwrap();
            stream.write_all(&bytes).await.unwrap();
        };
        let (reply, ()) = timeout(Duration::from_secs(5), async { tokio::join!(lookup, peer) })
            .await
            .unwrap();
        assert_eq!(
            reply.unwrap().answers[0].data,
            RData::A(A([192, 0, 2, 41].into()))
        );
        assert!(monitor.snapshot().quiescent());
    }

    #[tokio::test]
    async fn s01_resource_001_native_tc_retry_timeout_releases_tcp_ownership() {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let udp = UdpSocket::bind(tcp.local_addr().unwrap()).await.unwrap();
        let monitor = Monitor::default();
        let expected = ownership_query();
        let mut lookup = Box::pin(
            Connection::new(tcp.local_addr().unwrap(), None, Duration::from_secs(2))
                .send(expected.clone(), monitor.clone()),
        );
        let peer = tokio::spawn(accept_held_tcp_retry(tcp, udp, monitor.clone()));
        let mut stream = tokio::select! {
            result = &mut lookup => panic!("held TCP retry ended before its budget: {result:?}"),
            result = peer => result.expect("TCP retry peer task failed"),
        };
        assert_eq!(
            monitor.snapshot(),
            NativeSocketSnapshot {
                tcp_streams: 1,
                ..Default::default()
            }
        );

        let mut byte = [0; 1];
        let (result, eof) = tokio::join!(
            timeout(Duration::from_secs(3), &mut lookup),
            timeout(Duration::from_secs(3), stream.read(&mut byte)),
        );
        assert!(matches!(
            result.expect("native retry budget did not expire"),
            Err(NetError::Timeout)
        ));
        assert!(monitor.snapshot().quiescent());
        assert_eq!(
            eof.expect("timed-out retry did not close the peer stream")
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn s01_resource_001_cancelled_native_tc_retry_releases_tcp_ownership() {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let udp = UdpSocket::bind(tcp.local_addr().unwrap()).await.unwrap();
        let monitor = Monitor::default();
        let mut lookup = Box::pin(
            Connection::new(tcp.local_addr().unwrap(), None, Duration::from_secs(5))
                .send(ownership_query(), monitor.clone()),
        );
        let peer = tokio::spawn(accept_held_tcp_retry(tcp, udp, monitor.clone()));
        let mut stream = tokio::select! {
            result = &mut lookup => panic!("held TCP retry ended before cancellation: {result:?}"),
            result = peer => result.expect("TCP retry peer task failed"),
        };
        assert_eq!(
            monitor.snapshot(),
            NativeSocketSnapshot {
                tcp_streams: 1,
                ..Default::default()
            }
        );

        drop(lookup);
        assert!(monitor.snapshot().quiescent());
        let mut byte = [0; 1];
        assert_eq!(
            timeout(Duration::from_secs(2), stream.read(&mut byte))
                .await
                .expect("cancelled TCP retry did not close the peer stream")
                .unwrap(),
            0,
            "TCP peer must observe EOF after cancellation"
        );
    }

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
