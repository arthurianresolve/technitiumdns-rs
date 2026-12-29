//! A synchronous loopback peer keeps the DNS reply under the caller's control.
//! The TLS listener stays open so a second connection cannot pass as reuse.

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use base64::Engine as _;
use hickory_proto::op::{Message, MessageType};
use hickory_proto::rr::{
    DNSClass, Name, RData, Record, RecordType,
    rdata::{A, NS},
};
use rustls::{ServerConfig, ServerConnection, StreamOwned};

use super::{REPORT_TIMEOUT, answer};

pub(super) const QUIET: Duration = Duration::from_millis(500);

/// Each request is read and checked before it can be released. A timeout only
/// counts as silence after a successful exchange on the same live peer.
pub(super) enum Peer {
    Udp {
        socket: UdpSocket,
        source: Option<SocketAddr>,
    },
    Iterative {
        socket: UdpSocket,
        source: Option<SocketAddr>,
        bootstrap_qnames: Vec<String>,
        peer_queries: usize,
    },
    Dot {
        listener: TcpListener,
        config: Arc<ServerConfig>,
        pem: String,
        stream: Option<Box<StreamOwned<ServerConnection, TcpStream>>>,
    },
}

impl Peer {
    pub(super) fn udp() -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_read_timeout(Some(REPORT_TIMEOUT)).unwrap();
        Self::Udp {
            socket,
            source: None,
        }
    }

    pub(super) fn dot() -> Self {
        let identity = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::engine::general_purpose::STANDARD.encode(identity.cert.der())
        );
        let mut config = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![identity.cert.der().clone()],
            identity.signing_key.serialize_der().try_into().unwrap(),
        )
        .unwrap();
        config.alpn_protocols = vec![b"dot".to_vec()];
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        Self::Dot {
            listener,
            config: Arc::new(config),
            pem,
            stream: None,
        }
    }

    /// Bind the synthetic root at the standard DNS port inside the capture's
    /// private network namespace. The native recursor accepts root IPs only.
    pub(super) fn iterative() -> Self {
        let socket = UdpSocket::bind("127.0.0.12:53").unwrap();
        socket.set_read_timeout(Some(REPORT_TIMEOUT)).unwrap();
        Self::Iterative {
            socket,
            source: None,
            bootstrap_qnames: Vec::new(),
            peer_queries: 0,
        }
    }

    pub(super) fn address(&self) -> SocketAddr {
        match self {
            Self::Udp { socket, .. } => socket.local_addr().unwrap(),
            Self::Iterative { socket, .. } => socket.local_addr().unwrap(),
            Self::Dot { listener, .. } => listener.local_addr().unwrap(),
        }
    }

    pub(super) fn receive(&mut self, name: &str) -> Message {
        let query = match self {
            Self::Udp { socket, source } => {
                let mut wire = [0; 4096];
                let (size, from) = socket.recv_from(&mut wire).unwrap();
                *source = Some(from);
                Message::from_vec(&wire[..size]).unwrap()
            }
            Self::Iterative { .. } => {
                panic!("iterative roots use receive_iterative_leaf")
            }
            Self::Dot {
                listener,
                config,
                stream,
                ..
            } => {
                let stream = stream.get_or_insert_with(|| {
                    let until = Instant::now() + REPORT_TIMEOUT;
                    let socket = loop {
                        match listener.accept() {
                            Ok((socket, _)) => break socket,
                            Err(e)
                                if e.kind() == ErrorKind::WouldBlock && Instant::now() < until =>
                            {
                                thread::sleep(Duration::from_millis(5))
                            }
                            Err(e) => panic!("missing DoT connection: {e}"),
                        }
                    };
                    socket.set_read_timeout(Some(REPORT_TIMEOUT)).unwrap();
                    socket.set_write_timeout(Some(REPORT_TIMEOUT)).unwrap();
                    Box::new(StreamOwned::new(
                        ServerConnection::new(config.clone()).unwrap(),
                        socket,
                    ))
                });
                let query = super::read_tcp(stream);
                assert_eq!(stream.conn.server_name(), Some("localhost"));
                query
            }
        };
        assert_eq!(query.metadata.message_type, MessageType::Query);
        assert_eq!(query.queries.len(), 1);
        assert_eq!(query.queries[0].name().to_ascii(), format!("{name}."));
        assert_eq!(query.queries[0].query_class(), DNSClass::IN);
        assert_eq!(query.queries[0].query_type(), RecordType::A);
        query
    }

    /// Answer a bounded sequence of synthetic delegation lookups before
    /// holding the terminal A query against the controlled root peer.
    pub(super) fn receive_iterative_leaf(&mut self, name: &str) -> (Message, Vec<String>, usize) {
        let Self::Iterative {
            socket,
            source,
            bootstrap_qnames,
            peer_queries,
        } = self
        else {
            panic!("receive_iterative_leaf requires an iterative peer")
        };
        loop {
            let mut wire = [0; 4096];
            let (size, from) = socket.recv_from(&mut wire).unwrap();
            *peer_queries += 1;
            let query = Message::from_vec(&wire[..size]).unwrap();
            assert_eq!(query.metadata.message_type, MessageType::Query);
            assert_eq!(query.metadata.recursion_desired, false, "iterative RD bit");
            assert_eq!(query.queries.len(), 1);
            assert_eq!(query.queries[0].query_class(), DNSClass::IN);
            match query.queries[0].query_type() {
                RecordType::NS => {
                    let expected = [
                        "com.",
                        "example.com.",
                        "fixture.example.com.",
                        "resource.fixture.example.com.",
                        "native.resource.fixture.example.com.",
                    ];
                    assert!(
                        bootstrap_qnames.len() < expected.len(),
                        "too many iterative bootstrap queries"
                    );
                    let qname = query.queries[0].name().to_ascii();
                    assert_eq!(
                        bootstrap_qnames.as_slice(),
                        &expected[..bootstrap_qnames.len()],
                        "unexpected iterative bootstrap sequence before {qname}"
                    );
                    assert_eq!(
                        qname,
                        expected[bootstrap_qnames.len()],
                        "unexpected iterative bootstrap query name"
                    );
                    assert!(
                        !bootstrap_qnames.contains(&qname),
                        "repeated iterative bootstrap query {qname}"
                    );
                    bootstrap_qnames.push(qname.clone());
                    let mut response = Message::response(query.metadata.id, query.metadata.op_code);
                    response.add_query(query.queries[0].clone());
                    let zone = query.queries[0].name().clone();
                    let ns_name = Name::from_ascii(format!("ns.{qname}")).unwrap();
                    let delegation = Record::from_rdata(zone, 60, RData::NS(NS(ns_name.clone())));
                    if qname == "." {
                        response.metadata.authoritative = true;
                        response.add_answer(delegation);
                    } else {
                        response.add_authority(delegation);
                    }
                    response.add_additional(Record::from_rdata(
                        ns_name,
                        60,
                        RData::A(A([127, 0, 0, 12].into())),
                    ));
                    let response = response.to_vec().unwrap();
                    assert_eq!(socket.send_to(&response, from).unwrap(), response.len());
                }
                RecordType::A if query.queries[0].name().to_ascii() == format!("{name}.") => {
                    *source = Some(from);
                    return (query, bootstrap_qnames.clone(), *peer_queries);
                }
                kind => panic!(
                    "unexpected synthetic iterative query {} {kind:?}",
                    query.queries[0].name()
                ),
            }
        }
    }

    pub(super) fn release(&mut self, query: &Message) {
        let wire = answer(query).to_vec().unwrap();
        match self {
            Self::Udp { socket, source } => {
                assert_eq!(
                    socket.send_to(&wire, source.take().unwrap()).unwrap(),
                    wire.len()
                );
            }
            Self::Iterative { socket, source, .. } => {
                assert_eq!(
                    socket.send_to(&wire, source.take().unwrap()).unwrap(),
                    wire.len()
                );
            }
            Self::Dot { stream, .. } => {
                let stream = stream.as_mut().unwrap();
                stream
                    .write_all(&(wire.len() as u16).to_be_bytes())
                    .unwrap();
                stream.write_all(&wire).unwrap();
                stream.flush().unwrap();
            }
        }
    }

    /// Reject even one extra byte, datagram or reconnect. EOF and peer errors
    /// invalidate the observation and cannot be reported as zero requests.
    pub(super) fn assert_quiet(&mut self, duration: Duration) {
        let mut byte = [0];
        let error = match self {
            Self::Udp { socket, .. } => {
                socket.set_read_timeout(Some(duration)).unwrap();
                let error = socket.recv_from(&mut byte).unwrap_err();
                socket.set_read_timeout(Some(REPORT_TIMEOUT)).unwrap();
                error
            }
            Self::Iterative { socket, .. } => {
                socket.set_read_timeout(Some(duration)).unwrap();
                let error = socket.recv_from(&mut byte).unwrap_err();
                socket.set_read_timeout(Some(REPORT_TIMEOUT)).unwrap();
                error
            }
            Self::Dot {
                listener, stream, ..
            } => {
                let stream = stream.as_mut().unwrap();
                stream.sock.set_read_timeout(Some(duration)).unwrap();
                let error = stream.read(&mut byte).unwrap_err();
                stream.sock.set_read_timeout(Some(REPORT_TIMEOUT)).unwrap();
                assert_eq!(listener.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
                error
            }
        };
        assert!(
            matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
            "{error}"
        );
    }

    pub(super) fn assert_closed(&mut self) {
        if let Self::Dot {
            listener, stream, ..
        } = self
        {
            // Dropping a TLS stream can close TCP without a close_notify.
            assert_eq!(stream.as_mut().unwrap().sock.read(&mut [0]).unwrap(), 0);
            assert_eq!(listener.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
        }
    }
}
