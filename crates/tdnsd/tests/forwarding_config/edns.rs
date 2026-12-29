//! S03-EDE-OPTIONS-COMPACT-VALID, S05-FORWARD-004 and S05-POS-EDE-ADMISSION.
use super::*;
use crate::udp_observation::recv_for;

#[derive(serde::Deserialize)]
struct Case {
    id: String,
    options: Vec<(u16, Vec<u8>)>,
    survivors: Vec<(u16, Vec<u8>)>,
    diagnostics: Vec<Vec<u8>>,
}

fn cases() -> Vec<Case> {
    let cases: Vec<Case> = serde_json::from_str(include_str!(
        "../../../../evidence/s05/encrypted-options/cases.json"
    ))
    .unwrap();
    assert_eq!(cases.len(), 9);
    cases
}

fn options(values: &[(u16, Vec<u8>)]) -> Edns {
    let mut opt = Edns::new();
    opt.set_max_payload(1232);
    for (code, data) in values {
        opt.options_mut()
            .insert(EdnsOption::Unknown(*code, data.clone()));
    }
    opt
}

struct Peer {
    address: SocketAddr,
    observed: mpsc::Receiver<(usize, Message)>,
    stop: tokio::sync::oneshot::Sender<()>,
    task: thread::JoinHandle<()>,
}

fn encrypted_peer(
    transport: Transport,
    identity: Arc<TlsIdentity>,
    peer_rr: Record,
    peer_options: Edns,
) -> Peer {
    let (ready_tx, ready_rx) = mpsc::channel();
    let (seen_tx, seen_rx) = mpsc::channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let server = thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                ready_tx.send(listener.local_addr().unwrap()).unwrap();
                let reply = move |request: tdns_transport::ClientRequest| {
                    let query = Message::from_vec(&request.payload).unwrap();
                    seen_tx
                        .send((request.payload.len(), query.clone()))
                        .unwrap();
                    let mut answer = Message::response(query.metadata.id, query.metadata.op_code);
                    answer.queries.clone_from(&query.queries);
                    answer.add_answer(peer_rr.clone());
                    answer.metadata.recursion_desired = query.metadata.recursion_desired;
                    answer.metadata.recursion_available = true;
                    answer.set_edns(peer_options.clone());
                    std::future::ready(Some(answer.to_vec().unwrap()))
                };
                let shutdown = async {
                    let _ = stop_rx.await;
                };
                if matches!(transport, Transport::Dot) {
                    serve_dot(
                        listener,
                        &identity,
                        IngressLimits::default(),
                        reply,
                        shutdown,
                    )
                    .await
                    .unwrap();
                } else {
                    serve_doh2(
                        listener,
                        &identity,
                        IngressLimits::default(),
                        reply,
                        shutdown,
                    )
                    .await
                    .unwrap();
                }
            });
    });
    let peer = ready_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    Peer {
        address: peer,
        observed: seen_rx,
        stop: stop_tx,
        task: server,
    }
}

fn question(name: Name, id: u16) -> Message {
    let mut query = Message::query();
    query.metadata.id = id;
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(name, RecordType::A));
    query.set_edns(options(&[]));
    query
}

fn client_reply(
    client: &UdpSocket,
    listener: SocketAddr,
    query: &Message,
    answer: &Record,
    label: &str,
) -> Edns {
    let mut buf = [0; 1232];
    let (size, from) = recv_for(client, &mut buf, Duration::from_secs(3)).unwrap();
    assert_eq!(from, listener);
    let reply = Message::from_vec(&buf[..size]).unwrap();
    assert_eq!(reply.metadata.id, query.metadata.id);
    assert_eq!(
        reply.metadata.response_code,
        ResponseCode::NoError,
        "{label}: {:?}",
        ede_details(&reply)
    );
    assert!(reply.metadata.recursion_available && reply.metadata.recursion_desired);
    assert!(!reply.metadata.authentic_data && !reply.metadata.checking_disabled);
    assert!(!reply.metadata.truncation && !reply.metadata.authoritative);
    assert_eq!(reply.queries, query.queries);
    assert_eq!(reply.answers.len(), 1);
    assert_eq!(reply.answers[0].name, answer.name);
    assert_eq!(reply.answers[0].data, answer.data);
    assert!((59..=60).contains(&reply.answers[0].ttl));
    assert!(reply.authorities.is_empty() && reply.additionals.is_empty());
    let opt = reply.edns.unwrap();
    assert_eq!(opt.max_payload(), 1232);
    assert!(!opt.flags().dnssec_ok);
    opt
}

enum Route {
    Explicit { pad: bool },
    Native,
}

struct Trial {
    label: String,
    route: Route,
    peer_options: Edns,
    cold: Edns,
}

#[derive(Clone, Copy)]
enum Transport {
    Dot,
    Doh2,
}

impl Transport {
    fn protocol(self) -> &'static str {
        match self {
            Self::Dot => "Tls",
            Self::Doh2 => "Https",
        }
    }

    fn domain(self) -> &'static str {
        match self {
            Self::Dot => "dot-forward.lab.example.com",
            Self::Doh2 => "doh-forward.lab.example.com",
        }
    }
}

impl Trial {
    fn start(
        &self,
        config: &Path,
        ca: &Path,
        addr: SocketAddr,
        transport: Transport,
    ) -> (Daemon, SocketAddr) {
        let protocol = transport.protocol();
        let domain = transport.domain();
        let scheme = protocol.to_ascii_lowercase();
        let path = match transport {
            Transport::Dot => "",
            Transport::Doh2 => "/dns-query",
        };
        match self.route {
            Route::Explicit { pad } => {
                let settings = serde_json::json!({
                    "networkGroupMap": {"127.0.0.1/32":"one"},
                    "forwarders": [{"name":"peer","forwarderProtocol":protocol,"dnssecValidation":false,
                        "forwarderAddresses":[format!("{scheme}://localhost:{}{path} ({addr})", addr.port())]}],
                    "groups": [{"name":"one","forwardings":[{"domains":[domain],"forwarders":["peer"]}]}]
                });
                std::fs::write(config, settings.to_string()).unwrap();
                let flags = if pad {
                    &["--forwarder-edns-padding"][..]
                } else {
                    &[][..]
                };
                start_with_options(config, None, Some(ca), flags)
            }
            Route::Native => {
                let settings = serde_json::json!({"views":[{"clients":"127.0.0.0/8",
                        "default":{"mode":scheme,"address":addr,"tls_name":"localhost","validate":false}}]});
                std::fs::write(config, settings.to_string()).unwrap();
                let child = Command::new(DAEMON)
                    .args([
                        "--admin-listen",
                        "127.0.0.1:0",
                        "--dns-listen",
                        "127.0.0.1:0",
                        "--resolver-config",
                    ])
                    .arg(config)
                    .env("SSL_CERT_FILE", ca)
                    .stdout(Stdio::piped())
                    .spawn()
                    .unwrap();
                wait_for_dns(child)
            }
        }
    }
}

pub(super) fn padding_trials(cases: &[(bool, bool)]) {
    encrypted_trials(
        cases
            .iter()
            .map(|&(pad, padded_reply)| Trial {
                label: format!("query padding={pad}, peer padding={padded_reply}"),
                route: Route::Explicit { pad },
                peer_options: padding(padded_reply),
                cold: options(&[]),
            })
            .collect(),
    );
}

fn padding(enabled: bool) -> Edns {
    if enabled {
        options(&[(12, vec![0; 31])])
    } else {
        options(&[])
    }
}

#[test]
fn s05_forward_004_native_encrypted_reply_padding_is_hop_local() {
    encrypted_trials(
        [false, true]
            .map(|padded| Trial {
                label: format!("native peer padding={padded}"),
                route: Route::Native,
                peer_options: padding(padded),
                cold: options(&[]),
            })
            .into(),
    );
}

#[test]
fn s05_pos_ede_admission_native_dot_and_doh2() {
    encrypted_trials(
        cases()
            .into_iter()
            .map(|case| Trial {
                label: case.id,
                route: Route::Native,
                peer_options: options(&case.options),
                cold: options(
                    &case
                        .diagnostics
                        .into_iter()
                        .map(|v| (15, v))
                        .collect::<Vec<_>>(),
                ),
            })
            .collect(),
    );
}

fn encrypted_trials(cases: Vec<Trial>) {
    let scratch = Scratch::new();
    let ca = scratch.0.join("upstream-ca.pem");
    let config = scratch.0.join("forwarding.json");
    let pair = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    std::fs::write(
        &ca,
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::engine::general_purpose::STANDARD.encode(pair.cert.der().as_ref()),
        ),
    )
    .unwrap();
    let identity = Arc::new(
        TlsIdentity::from_der(
            vec![pair.cert.der().clone()],
            PrivateKeyDer::try_from(pair.signing_key.serialize_der()).unwrap(),
        )
        .unwrap(),
    );
    let client = client_socket();
    for transport in [Transport::Dot, Transport::Doh2] {
        let protocol = transport.protocol();
        let name = Name::from_ascii(format!("{}.", transport.domain())).unwrap();
        let rr = Record::from_rdata(name.clone(), 60, RData::A(A::new(192, 0, 2, 45)));
        for trial in &cases {
            let peer = encrypted_peer(
                transport,
                Arc::clone(&identity),
                rr.clone(),
                trial.peer_options.clone(),
            );
            let (mut daemon, listener) = trial.start(&config, &ca, peer.address, transport);
            for id in [21, 22] {
                let query = question(name.clone(), id);
                let wire = query.to_vec().unwrap();
                client.send_to(&wire, listener).unwrap();
                let opt = client_reply(&client, listener, &query, &rr, &trial.label);
                let expected = if id == 21 {
                    trial.cold.clone()
                } else {
                    options(&[])
                };
                assert_eq!(
                    opt.options().as_ref(),
                    expected.options().as_ref(),
                    "{protocol} {}, id={id}",
                    trial.label
                );
                if id == 21 {
                    let (size, observed) =
                        peer.observed.recv_timeout(Duration::from_secs(1)).unwrap();
                    assert_eq!(observed.queries, query.queries);
                    assert!(observed.metadata.recursion_desired);
                    assert!(!observed.metadata.checking_disabled);
                    assert_eq!(wire.len(), 56);
                    let opt = observed.edns.unwrap();
                    assert_eq!(opt.max_payload(), 1232);
                    assert_eq!(opt.flags().dnssec_ok, matches!(trial.route, Route::Native));
                    let pads = opt.options().get_all(EdnsCode::Padding);
                    if matches!(trial.route, Route::Explicit { pad: true }) {
                        assert_eq!(size, 128);
                        assert_eq!(
                            pads,
                            vec![&EdnsOption::Unknown(12, vec![0; 128 - wire.len() - 4])]
                        );
                    } else {
                        assert_eq!(size, wire.len());
                        assert!(pads.is_empty());
                    }
                }
            }
            assert!(matches!(
                peer.observed.recv_timeout(Duration::from_millis(100)),
                Err(mpsc::RecvTimeoutError::Timeout)
            ));
            stop(&mut daemon);
            peer.stop.send(()).unwrap();
            peer.task.join().unwrap();
        }
    }
}

fn client_socket() -> UdpSocket {
    UdpSocket::bind("127.0.0.1:0").unwrap()
}

#[test]
fn s03_ede_options_compact_valid_preserves_surviving_bytes_and_order() {
    let name = Name::from_ascii("a.forward.example.").unwrap();
    let rr = Record::from_rdata(name.clone(), 60, RData::A(A::new(192, 0, 2, 53)));
    for case in cases() {
        let peer = client_socket();
        let client = client_socket();
        let (mut daemon, listener) = start_default_udp(peer.local_addr().unwrap(), &[]);
        // Unrelated OPT options prevent admission on the explicit forwarding path.
        let cacheable = case.options.iter().all(|(code, _)| *code == 15);
        for id in [0x5e01, 0x5e02] {
            let query = question(name.clone(), id);
            let wire = query.to_vec().unwrap();
            client.send_to(&wire, listener).unwrap();
            let fetched = id == 0x5e01 || !cacheable;
            if fetched {
                let mut buf = [0; 1232];
                let (size, source) = recv_for(&peer, &mut buf, Duration::from_secs(3)).unwrap();
                assert_eq!(&buf[..size], wire);
                let mut reply = Message::response(id, OpCode::Query);
                reply.metadata.recursion_desired = true;
                reply.metadata.recursion_available = true;
                reply.queries.clone_from(&query.queries);
                reply.add_answer(rr.clone());
                reply.set_edns(options(&case.options));
                peer.send_to(&reply.to_vec().unwrap(), source).unwrap();
            }
            let opt = client_reply(&client, listener, &query, &rr, &case.id);
            let expected = if fetched {
                options(&case.survivors)
            } else {
                options(&[])
            };
            assert_eq!(
                opt.options().as_ref(),
                expected.options().as_ref(),
                "{}",
                case.id
            );
        }
        let extra = recv_for(&peer, &mut [0; 1232], Duration::from_millis(100));
        assert!(
            matches!(&extra, Err(error) if matches!(error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)),
            "{}: expected a quiet upstream socket, got {extra:?}",
            case.id
        );
        stop(&mut daemon);
    }
}
