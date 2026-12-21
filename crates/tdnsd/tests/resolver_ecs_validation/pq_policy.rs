use super::*;

#[test]
#[ignore = "requires isolated network namespace, validation peer binary and tdns-resolver/fixture-roots"]
fn s05_pq_dnssec_002_native_views_require_advertised_pq_paths() {
    let peer_binary = PathBuf::from(std::env::var_os("TDNS_SIGNED_PEER_BIN").unwrap());
    let outer_ns = PathBuf::from(std::env::var_os("TDNS_OUTER_NETNS").unwrap());
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    let namespace = isolated_loopback(&root, &outer_ns);
    let commit = committed_source(&root);
    let run = root.join(".reference/q044-pq-policy-runs").join(format!(
        "run-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&run).unwrap();
    fs::write(
        run.join("run.json"),
        json!({
            "case":"S05-PQ-DNSSEC-002", "source_commit":commit,
            "network_namespace":namespace, "test_process":std::process::id(),
            "test_binary_sha256":digest(&std::env::current_exe().unwrap()),
            "daemon_binary_sha256":digest(Path::new(DAEMON)),
            "peer_binary_sha256":digest(&peer_binary),
            "cargo_lock_sha256":digest(&root.join("Cargo.lock")),
            "rustc":command_output("rustc", &["+1.99.1", "--version"], &root)
        })
        .to_string(),
    )
    .unwrap();
    let mut summaries = Vec::new();
    for (workload, ordinary_secure, strict_secure) in [
        ("dnssec_algorithm_15", true, true),
        ("dnssec_algorithm_18", true, true),
        ("dnssec_algorithm_19", true, true),
        ("dnssec_dual_valid", true, true),
        ("dnssec_dual_classical_leaf_bad", true, true),
        ("dnssec_dual_pq_leaf_bad", true, false),
        ("dnssec_dual_both_leaf_bad", false, false),
        ("dnssec_dual_pq_only_valid", true, true),
        ("dnssec_dual_pq_only_bad_dnskey", false, false),
        ("dnssec_mixed_ds_18", true, false),
        ("dnssec_mixed_ds_19", true, false),
    ] {
        for route_mode in ["forward", "conditional", "iterative"] {
            let case_dir = run.join(format!("{workload}-{route_mode}"));
            fs::create_dir(&case_dir).unwrap();
            let peer_trace = case_dir.join("peer.jsonl");
            let mut peer = Process(
                Command::new(&peer_binary)
                    .arg(&outer_ns)
                    .args([
                        "--daemon-peer",
                        if route_mode == "iterative" {
                            "iterative"
                        } else {
                            "validation"
                        },
                        workload,
                    ])
                    .arg(&case_dir)
                    .stdout(Stdio::from(File::create(&peer_trace).unwrap()))
                    .stderr(Stdio::from(
                        File::create(case_dir.join("peer.stderr")).unwrap(),
                    ))
                    .spawn()
                    .unwrap(),
            );
            let key = wait_for_key(&case_dir.join("key"), &mut peer);
            let target = if route_mode == "iterative" {
                json!({"mode":"iterative", "roots":["127.0.0.12"],
                    "source":"127.0.0.22", "validate":true, "fixture_key":key})
            } else {
                json!({"mode":"udp", "address":"127.0.0.12:8854",
                    "source":"127.0.0.22", "validate":true, "fixture_key":key})
            };
            let mut views = Vec::new();
            for (client, require_pq) in [(31, false), (32, true)] {
                let mut view = json!({"clients":format!("127.0.0.{client}/32"),
                    "default":target, "require_pq_dnssec":require_pq});
                if route_mode == "conditional" {
                    view["rules"] = json!([{"domains":["lab.example.com"], "target":target}]);
                }
                views.push(view);
            }
            let config = case_dir.join("resolver.json");
            fs::write(&config, json!({"views":views}).to_string()).unwrap();
            let (mut daemon, listener) = start_daemon(&config, &case_dir);
            let mut observations = Vec::new();
            let mut cold_queries = 0;
            for warm in [false, true] {
                for (client, require_pq, secure) in
                    [(31, false, ordinary_secure), (32, true, strict_secure)]
                {
                    let reply = policy_query(client, listener, false);
                    assert_eq!(
                        reply.metadata.response_code,
                        if secure {
                            ResponseCode::NoError
                        } else {
                            ResponseCode::ServFail
                        },
                        "{workload} route={route_mode} strict={require_pq} warm={warm}"
                    );
                    assert_eq!(reply.metadata.authentic_data, secure);
                    assert_eq!(
                        reply
                            .answers
                            .iter()
                            .any(|r| r.record_type() == RecordType::A),
                        secure
                    );
                    if !secure {
                        assert!(ede(&reply).iter().any(|entry| entry["code"] == 6));
                    }
                    observations.push(json!({"require_pq":require_pq, "warm":warm,
                        "rcode":u16::from(reply.metadata.response_code),
                        "ad":reply.metadata.authentic_data, "ede":ede(&reply)}));
                }
                thread::sleep(Duration::from_millis(20));
                let peer_queries = trace(&peer_trace).len();
                if warm {
                    assert_eq!(
                        peer_queries, cold_queries,
                        "warm policy view caused more peer work"
                    );
                } else {
                    assert!(peer_queries > 0);
                    cold_queries = peer_queries;
                }
            }
            if !strict_secure {
                // CD explicitly requests unchecked data, never an authenticated result.
                let reply = policy_query(32, listener, true);
                assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
                assert!(!reply.metadata.authentic_data);
                assert!(reply.metadata.checking_disabled);
                assert!(
                    reply
                        .answers
                        .iter()
                        .any(|r| r.record_type() == RecordType::A)
                );
                observations.push(json!({"cd":true, "rcode":0, "ad":false, "ede":ede(&reply)}));
            }
            assert!(peer.0.try_wait().unwrap().is_none());
            daemon.0.kill().unwrap();
            daemon.0.wait().unwrap();
            summaries.push(json!({"workload":workload, "route":route_mode,
                "ordinary_secure":ordinary_secure, "strict_secure":strict_secure,
                "observations":observations, "cold_peer_queries":cold_queries}));
        }
    }
    assert_eq!(committed_source(&root), commit);
    assert_eq!(isolated_loopback(&root, &outer_ns), namespace);
    fs::write(
        run.join("summary.json"),
        json!({"case":"S05-PQ-DNSSEC-002",
        "source_commit":commit, "cases":summaries})
        .to_string(),
    )
    .unwrap();
    println!("S05-PQ-DNSSEC-002 observations: {}", run.display());
}

fn policy_query(client: u8, listener: SocketAddr, cd: bool) -> Message {
    let socket = UdpSocket::bind((std::net::Ipv4Addr::new(127, 0, 0, client), 0)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut query = Message::new(0x4402, MessageType::Query, OpCode::Query);
    query.metadata.recursion_desired = true;
    query.metadata.authentic_data = true;
    query.metadata.checking_disabled = cd;
    query.add_query(hickory_proto::op::Query::query(
        hickory_proto::rr::Name::from_ascii(NAME).unwrap(),
        RecordType::A,
    ));
    query.set_edns(hickory_proto::op::Edns::new());
    socket.send_to(&query.to_vec().unwrap(), listener).unwrap();
    let mut bytes = [0; 4096];
    let (size, from) = socket.recv_from(&mut bytes).unwrap();
    assert_eq!(from, listener);
    let reply = Message::from_vec(&bytes[..size]).unwrap();
    assert_eq!(reply.metadata.id, query.metadata.id);
    assert_eq!(reply.queries, query.queries);
    assert!(
        !reply.metadata.truncation,
        "DO=0 policy probe should fit in UDP"
    );
    reply
}
