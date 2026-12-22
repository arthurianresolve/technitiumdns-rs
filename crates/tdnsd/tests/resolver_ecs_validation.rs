//! S05-ECS-001: replay original client packets against an isolated signed peer.
#![cfg(target_os = "linux")]

use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hickory_proto::dnssec::rdata::RRSIG;
use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsCode, EdnsOption};
use hickory_proto::rr::{RData, RecordType};
use serde_json::{Value, json};

const DAEMON: &str = env!("CARGO_BIN_EXE_tdnsd");
const NAME: &str = "lab.example.com.";
const REVIEWED_REFERENCE_SHA256: &str =
    "32014b967be37791973659dd4c36b63e2c63e232ec2a4d0607cbf76884024ddd";

#[path = "resolver_ecs_validation/pq_policy.rs"]
mod pq_policy;

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn field<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("missing {key}"))
}

fn hex(bytes: &[u8]) -> String {
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut result, "{byte:02x}").unwrap();
    }
    result
}

fn unhex(value: &str) -> Vec<u8> {
    assert!(value.len().is_multiple_of(2), "odd hex length");
    (0..value.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&value[index..index + 2], 16).unwrap())
        .collect()
}

fn ecs(message: &Message) -> Option<ClientSubnet> {
    let options = message
        .edns
        .as_ref()
        .map(|edns| edns.options().get_all(EdnsCode::Subnet))
        .unwrap_or_default();
    match options.as_slice() {
        [] => None,
        [EdnsOption::Subnet(subnet)] => Some(*subnet),
        _ => panic!("expected at most one ECS option"),
    }
}

fn ede(message: &Message) -> Vec<Value> {
    message
        .edns
        .iter()
        .flat_map(|edns| edns.options().get_all(EdnsCode::Unknown(15)))
        .map(|option| match option {
            EdnsOption::Unknown(15, data) if data.len() >= 2 => json!({
                "code":u16::from_be_bytes([data[0], data[1]]),
                "text":String::from_utf8(data[2..].to_vec()).unwrap()
            }),
            _ => panic!("malformed EDE option"),
        })
        .collect()
}

fn trace(path: &Path) -> Vec<Value> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn command_output(program: &str, args: &[&str], root: &Path) -> String {
    let output = Command::new(program)
        .args(args)
        .current_dir(root)
        .output()
        .unwrap_or_else(|error| panic!("cannot run {program}: {error}"));
    assert!(
        output.status.success(),
        "{program} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

fn digest(path: &Path) -> String {
    let output = Command::new("sha256sum").arg(path).output().unwrap();
    assert!(
        output.status.success(),
        "sha256sum failed for {}",
        path.display()
    );
    String::from_utf8(output.stdout).unwrap()[..64].to_owned()
}

fn committed_source(root: &Path) -> String {
    // The test binary alone cannot prove which modified sources Cargo compiled.
    // Require the affected crates, harness and frozen oracle to match one Git
    // revision before and after the replay. Other slice work may coexist.
    let paths = [
        "Cargo.toml",
        "Cargo.lock",
        "rust-toolchain.toml",
        ".cargo",
        "crates",
        "vendor",
        "tools/resolver-spike/Cargo.toml",
        "tools/resolver-spike/Cargo.lock",
        "tools/resolver-spike/src",
        "tools/reference/compare_native_validation_ecs.py",
        "tools/reference/compare_policy_lists.py",
        "tools/reference/compare_resolver_validation_ecs.py",
        "tools/reference/compare_resolver_validation.py",
        "tools/reference/policy_report_wire.py",
        "evidence/s05/resolver-validation-ecs-inputs.json",
        "evidence/s05/resolver-validation-ecs-reference.json",
    ];
    let mut args = vec!["status", "--porcelain", "--untracked-files=all", "--"];
    args.extend(paths);
    assert!(
        command_output("git", &args, root).is_empty(),
        "S05 candidate source, harness or frozen oracle is uncommitted"
    );
    command_output("git", &["rev-parse", "HEAD"], root)
}

fn isolated_loopback(root: &Path, outer: &Path) -> Value {
    let inner = fs::read_link("/proc/self/ns/net").unwrap();
    assert_ne!(
        outer.as_os_str(),
        inner.as_os_str(),
        "expected a distinct network namespace"
    );
    let links: Value =
        serde_json::from_str(&command_output("ip", &["-j", "link", "show"], root)).unwrap();
    let links = links.as_array().unwrap();
    assert_eq!(links.len(), 1, "S05 requires only a loopback interface");
    assert_eq!(links[0]["ifname"], "lo");
    let flags = links[0]["flags"].as_array().unwrap();
    assert!(flags.iter().any(|flag| flag == "LOOPBACK"));
    assert!(flags.iter().any(|flag| flag == "UP"));
    let mut routes = serde_json::Map::new();
    for (family, flag) in [("ipv4", "-4"), ("ipv6", "-6")] {
        let rows: Value = serde_json::from_str(&command_output(
            "ip",
            &["-j", flag, "route", "show", "table", "all"],
            root,
        ))
        .unwrap();
        let rows = rows.as_array().unwrap();
        assert!(
            rows.iter().all(|route| {
                route["dev"] == "lo" && route["dst"] != "default" && route["gateway"].is_null()
            }),
            "S05 namespace has a route outside loopback"
        );
        routes.insert(family.to_owned(), Value::Array(rows.clone()));
    }
    json!({
        "outer_namespace": outer.to_string_lossy(),
        "inner_namespace": inner.to_string_lossy(),
        "interfaces": links,
        "routes": routes,
    })
}

fn wait_for_key(path: &Path, peer: &mut Process) -> [u8; 32] {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(bytes) = fs::read(path) {
            return bytes
                .try_into()
                .expect("signed peer root key must be 32 bytes");
        }
        assert!(peer.0.try_wait().unwrap().is_none(), "signed peer exited");
        assert!(Instant::now() < deadline, "signed peer did not publish key");
        thread::sleep(Duration::from_millis(5));
    }
}

fn start_daemon(config: &Path, directory: &Path) -> (Process, SocketAddr) {
    start_daemon_with_tls(config, directory, None, false)
}

fn start_daemon_with_tls(
    config: &Path,
    directory: &Path,
    trust_store: Option<&Path>,
    require_hybrid: bool,
) -> (Process, SocketAddr) {
    let mut command = Command::new(DAEMON);
    command
        .args([
            "--admin-listen",
            "127.0.0.1:0",
            "--dns-listen",
            "127.0.0.1:0",
        ])
        .arg("--resolver-config")
        .arg(config)
        .stdout(Stdio::piped())
        .stderr(Stdio::from(
            File::create(directory.join("daemon.stderr")).unwrap(),
        ));
    if let Some(trust_store) = trust_store {
        command.env("SSL_CERT_FILE", trust_store);
    }
    if require_hybrid {
        command.arg("--tls-require-hybrid");
    }
    let mut child = command.spawn().unwrap();
    let stdout = child.stdout.take().unwrap();
    let output = directory.join("daemon.stdout");
    let (send, receive) = mpsc::channel();
    thread::spawn(move || {
        let mut log = File::create(output).unwrap();
        for line in BufReader::new(stdout).lines() {
            let line = line.unwrap();
            writeln!(log, "{line}").unwrap();
            if let Some(address) = line.strip_prefix("DNS listening on ") {
                let _ = send.send(address.to_owned());
            }
        }
    });
    let address = receive
        .recv_timeout(Duration::from_secs(5))
        .expect("daemon did not become ready")
        .parse()
        .unwrap();
    (Process(child), address)
}

fn check_peer_trace(peer: &[Value]) {
    for entry in peer {
        assert_eq!(entry["source"], "127.0.0.22");
        assert_eq!(entry["do"], true);
        let leaf = entry["type"] == 1 && entry["name"] == NAME;
        if leaf {
            let request = &entry["ecs_request"];
            let response = &entry["ecs_response"];
            assert!(request.is_object() && response.is_object());
            assert_eq!(request["source"], 24);
            assert_eq!(request["scope"], 0);
            assert_eq!(response["source"], 24);
            assert_eq!(response["scope"], 24);
            assert_eq!(request["address"], response["address"]);
            assert!(matches!(
                request["address"].as_str(),
                Some("198.51.100.0" | "198.51.101.0")
            ));
            assert!(entry["request_hex"].as_str().is_some());
            assert!(entry["response_hex"].as_str().is_some());
        } else {
            assert!(
                entry["ecs_request"].is_null(),
                "DNSSEC metadata carried ECS"
            );
            assert!(
                entry["ecs_response"].is_null(),
                "DNSSEC metadata replied with ECS"
            );
        }
    }
}

fn run_trial(
    scenario: &str,
    input: &Value,
    reference: &Value,
    peer_binary: &Path,
    outer_ns: &Path,
    directory: &Path,
) -> Vec<String> {
    let trial_dir = directory.join(scenario);
    fs::create_dir(&trial_dir).unwrap();
    let peer_trace = trial_dir.join("peer.jsonl");
    let mut peer = Process(
        Command::new(peer_binary)
            .arg(outer_ns)
            .args(["--daemon-peer", "validation", scenario])
            .arg(&trial_dir)
            .stdout(Stdio::from(File::create(&peer_trace).unwrap()))
            .stderr(Stdio::from(
                File::create(trial_dir.join("peer.stderr")).unwrap(),
            ))
            .spawn()
            .unwrap(),
    );
    let key = wait_for_key(&trial_dir.join("key"), &mut peer);
    let config = trial_dir.join("resolver.json");
    fs::write(
        &config,
        json!({
            "views": [{"clients":"127.0.0.0/8", "default":{
                "mode":"udp", "address":field(input, "peer"), "source":"127.0.0.22",
                "validate":true, "ecs":true, "fixture_key":key
            }}],
            "limits":{"max_ecs_v4":24}
        })
        .to_string(),
    )
    .unwrap();
    let (daemon, listener) = start_daemon(&config, &trial_dir);
    fs::write(
        trial_dir.join("process.json"),
        json!({
            "test": std::process::id(),
            "peer": peer.0.id(),
            "daemon": daemon.0.id(),
            "listener": listener.to_string(),
        })
        .to_string(),
    )
    .unwrap();
    let socket = UdpSocket::bind("127.0.0.31:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let trial = reference["trials"]
        .as_array()
        .unwrap()
        .iter()
        .find(|trial| trial["scenario"] == scenario)
        .expect("missing original scenario");
    let queries = input["queries"].as_array().unwrap();
    let originals = trial["replies"].as_array().unwrap();
    assert_eq!(queries.len(), 6);
    assert_eq!(originals.len(), queries.len());
    let mut issues = Vec::new();
    let mut counts = Vec::new();
    let mut leaf_scopes = Vec::new();
    for (index, (query, original)) in queries.iter().zip(originals).enumerate() {
        let phase = field(query, "phase");
        assert_eq!(original["phase"], phase);
        let wire = unhex(field(original, "query_hex"));
        let request = Message::from_vec(&wire).unwrap();
        let id = input["first_id"].as_u64().unwrap() as u16 + index as u16;
        assert_eq!(request.metadata.id, id);
        assert_eq!(
            request.metadata.checking_disabled,
            query["cd"].as_bool().unwrap()
        );
        assert_eq!(request.queries[0].name().to_string(), NAME);
        assert_eq!(request.queries[0].query_type(), RecordType::A);
        assert!(request.edns.as_ref().unwrap().flags().dnssec_ok);
        let client_ecs = ecs(&request).expect("original client query omitted ECS");
        assert_eq!(
            client_ecs.addr().to_string(),
            field(&query["client_ecs"], "address")
        );
        assert_eq!(client_ecs.source_prefix(), 32);
        assert_eq!(client_ecs.scope_prefix(), 0);

        socket.send_to(&wire, listener).unwrap();
        let mut buffer = [0; 4096];
        let (size, from) = socket.recv_from(&mut buffer).unwrap();
        assert_eq!(from, listener);
        let reply_wire = &buffer[..size];
        let mut wire_log = OpenOptions::new()
            .create(true)
            .append(true)
            .open(trial_dir.join("candidate-wire.jsonl"))
            .unwrap();
        writeln!(
            wire_log,
            "{}",
            json!({"scenario":scenario, "phase":phase, "query_hex":hex(&wire),
                "response_hex":hex(reply_wire)})
        )
        .unwrap();
        let reply = Message::from_vec(reply_wire).unwrap();
        thread::sleep(Duration::from_millis(
            input["observation_ms"].as_u64().unwrap(),
        ));
        let observed_peer = trace(&peer_trace);
        check_peer_trace(&observed_peer);
        let previous = counts.last().copied().unwrap_or(0);
        counts.push(observed_peer.len());
        let new_leaf: Vec<_> = observed_peer[previous..]
            .iter()
            .filter(|entry| entry["type"] == 1 && entry["name"] == NAME)
            .collect();
        for entry in &new_leaf {
            leaf_scopes.push(entry["ecs_request"]["address"].as_str().unwrap().to_owned());
        }
        let addresses: Vec<_> = reply
            .answers
            .iter()
            .filter_map(|record| match &record.data {
                RData::A(address) => Some(address.0.to_string()),
                _ => None,
            })
            .collect();
        let signatures: Vec<_> = reply
            .answers
            .iter()
            .filter_map(|record| {
                record
                    .try_borrow::<RRSIG>()
                    .map(|signature| u16::from(signature.data().input().type_covered))
            })
            .collect();
        let client_response_ecs = ecs(&reply);
        let summary = json!({
            "case":"S05-ECS-001", "scenario":scenario, "phase":phase,
            "query_hex":hex(&wire), "response_hex":hex(reply_wire),
            "id":reply.metadata.id, "rcode":u16::from(reply.metadata.response_code),
            "ad":reply.metadata.authentic_data, "cd":reply.metadata.checking_disabled,
            "do":reply.edns.as_ref().is_some_and(|edns| edns.flags().dnssec_ok),
            "addresses":&addresses,
            "signature_types":&signatures,
            "ede":ede(&reply),
            "answer_types":reply.answers.iter().map(|record| u16::from(record.record_type())).collect::<Vec<_>>(),
            "ecs":client_response_ecs.map(|value| json!({
                "address":value.addr().to_string(),
                "source":value.source_prefix(), "scope":value.scope_prefix()
            })),
            "peer_queries":observed_peer.len(), "new_leaf":new_leaf.len()
        });
        let mut log = OpenOptions::new()
            .create(true)
            .append(true)
            .open(trial_dir.join("candidate.jsonl"))
            .unwrap();
        writeln!(log, "{summary}").unwrap();
        assert_eq!(reply.metadata.id, id, "{scenario} {phase}");
        assert_eq!(reply.queries, request.queries, "{scenario} {phase}");
        assert!(
            reply
                .edns
                .as_ref()
                .is_some_and(|edns| edns.flags().dnssec_ok),
            "{scenario} {phase} lost reply DO"
        );
        assert_eq!(
            reply.metadata.checking_disabled,
            request.metadata.checking_disabled
        );
        if index == 1 || index == 3 || index == 5 {
            assert_eq!(counts[index], previous, "{scenario} {phase} warm peer work");
        }
        if index == 0 || index == 2 {
            let expected = if index == 0 {
                "198.51.100.0"
            } else {
                "198.51.101.0"
            };
            assert!(
                new_leaf
                    .iter()
                    .any(|entry| entry["ecs_request"]["address"] == expected),
                "{scenario} {phase} missed cold scope"
            );
        }
        if index < 4 || scenario == "signed_ecs" {
            assert_eq!(
                reply.metadata.response_code,
                ResponseCode::NoError,
                "{scenario} {phase}"
            );
            assert_eq!(addresses, ["192.0.2.1"], "{scenario} {phase}");
            if signatures != [u16::from(RecordType::A)] {
                issues.push(format!("{scenario} {phase} lost A-covering RRSIG"));
            }
            let option = client_response_ecs.expect("positive reply omitted ECS");
            let (std::net::IpAddr::V4(request_addr), std::net::IpAddr::V4(reply_addr)) =
                (client_ecs.addr(), option.addr())
            else {
                panic!("expected IPv4 ECS")
            };
            assert_eq!(request_addr.octets()[..3], reply_addr.octets()[..3]);
            assert!((24..=32).contains(&option.source_prefix()));
            assert_eq!(option.scope_prefix(), 24);
        } else {
            assert_eq!(
                reply.metadata.response_code,
                ResponseCode::ServFail,
                "{scenario} {phase}"
            );
            assert!(addresses.is_empty(), "bogus data reached checked caller");
        }
        if index >= 4 {
            assert_eq!(
                reply.metadata.authentic_data,
                scenario == "signed_ecs",
                "{scenario} {phase} checked DNSSEC result"
            );
        } else {
            assert!(
                !reply.metadata.authentic_data,
                "unchecked reply unexpectedly claimed AD"
            );
        }
    }
    assert!(counts[2] > counts[1], "second ECS scope did not reach peer");
    assert!(leaf_scopes.contains(&"198.51.100.0".to_owned()));
    assert!(leaf_scopes.contains(&"198.51.101.0".to_owned()));
    assert!(
        peer.0.try_wait().unwrap().is_none(),
        "signed peer exited early"
    );
    println!(
        "{scenario}: peer counts {counts:?}; observations: {}",
        trial_dir.display()
    );
    issues
}

#[test]
#[ignore = "requires isolated network namespace, original query bytes, signed peer binary and tdns-resolver/fixture-roots"]
fn s05_ecs_001_signed_validation_keeps_scopes_and_checked_state_separate() {
    let peer_binary = PathBuf::from(
        std::env::var_os("TDNS_SIGNED_PEER_BIN")
            .expect("set TDNS_SIGNED_PEER_BIN to the validation-enabled resolver-spike binary"),
    );
    assert!(peer_binary.is_file());
    let outer_ns = PathBuf::from(
        std::env::var_os("TDNS_OUTER_NETNS")
            .expect("set TDNS_OUTER_NETNS to readlink /proc/self/ns/net before unshare"),
    );
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    let namespace = isolated_loopback(&root, &outer_ns);
    let commit = committed_source(&root);
    let input: Value = serde_json::from_slice(
        &fs::read(root.join("evidence/s05/resolver-validation-ecs-inputs.json")).unwrap(),
    )
    .unwrap();
    let reference: Value = serde_json::from_slice(
        &fs::read(root.join("evidence/s05/resolver-validation-ecs-reference.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(input["case"], "S05-ECS-001");
    assert_eq!(input["peer"], "127.0.0.12:8854");
    assert_eq!(input["max_source"], 24);
    assert_eq!(
        digest(&root.join("evidence/s05/resolver-validation-ecs-reference.json")),
        REVIEWED_REFERENCE_SHA256,
        "Q043 requires a reviewed original report"
    );
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let directory = root
        .join(".reference/q043-native-signed-runs")
        .join(format!("run-{}-{unique}", std::process::id()));
    fs::create_dir_all(&directory).unwrap();
    fs::write(
        directory.join("run.json"),
        json!({
            "case": "S05-ECS-001",
            "source_commit": commit,
            "network_namespace": namespace,
            "test_process": std::process::id(),
            "test_binary": std::env::current_exe().unwrap(),
            "daemon_binary": DAEMON,
            "peer_binary": peer_binary,
            "rustc": command_output("rustc", &["+1.99.1", "--version"], &root),
            "test_binary_sha256": digest(&std::env::current_exe().unwrap()),
            "daemon_binary_sha256": digest(Path::new(DAEMON)),
            "peer_binary_sha256": digest(&peer_binary),
            "cargo_lock_sha256": digest(&root.join("Cargo.lock")),
            "input_sha256": digest(&root.join("evidence/s05/resolver-validation-ecs-inputs.json")),
            "reference_sha256": digest(&root.join("evidence/s05/resolver-validation-ecs-reference.json")),
        })
        .to_string(),
    )
    .unwrap();
    println!(
        "S05-ECS-001 candidate observations: {}",
        directory.display()
    );
    let mut issues = Vec::new();
    for scenario in ["signed_ecs", "altered_signature_ecs"] {
        issues.extend(run_trial(
            scenario,
            &input,
            &reference,
            &peer_binary,
            &outer_ns,
            &directory,
        ));
    }
    assert_eq!(
        committed_source(&root),
        commit,
        "candidate source changed during replay"
    );
    assert_eq!(
        isolated_loopback(&root, &outer_ns),
        namespace,
        "candidate network namespace changed during replay"
    );
    assert!(issues.is_empty(), "{}", issues.join("; "));
}

#[test]
#[ignore = "requires isolated network namespace, validation peer binary and tdns-resolver/fixture-roots"]
fn s05_pq_dnssec_001_integrated_routes_cover_algorithms_14_through_19() {
    let peer_binary = PathBuf::from(
        std::env::var_os("TDNS_SIGNED_PEER_BIN")
            .expect("set TDNS_SIGNED_PEER_BIN to the validation-enabled resolver-spike binary"),
    );
    let outer_ns = PathBuf::from(
        std::env::var_os("TDNS_OUTER_NETNS")
            .expect("set TDNS_OUTER_NETNS before entering the isolated namespace"),
    );
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    let namespace = isolated_loopback(&root, &outer_ns);
    let commit = committed_source(&root);
    let run = root
        .join(".reference/q044-dnssec-algorithm-runs")
        .join(format!(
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
            "case":"S05-PQ-DNSSEC-001", "source_commit":commit,
            "network_namespace":namespace.clone(),
            "test_process":std::process::id(),
            "test_binary_sha256":digest(&std::env::current_exe().unwrap()),
            "daemon_binary_sha256":digest(Path::new(DAEMON)),
            "peer_binary_sha256":digest(&peer_binary),
            "cargo_lock_sha256":digest(&root.join("Cargo.lock")),
            "rustc":command_output("rustc", &["+1.99.1", "--version"], &root)
        })
        .to_string(),
    )
    .unwrap();
    let cases = [
        ("dnssec_algorithm_14", "secure"),
        ("dnssec_algorithm_14_expired_dnskey", "bogus"),
        ("dnssec_algorithm_15", "secure"),
        ("dnssec_algorithm_15_expired_dnskey", "bogus"),
        ("dnssec_algorithm_18", "secure"),
        ("dnssec_algorithm_19", "secure"),
        ("dnssec_algorithm_18_invalid", "bogus"),
        ("dnssec_algorithm_19_invalid", "bogus"),
        ("dnssec_algorithm_18_expired_rrsig", "bogus"),
        ("dnssec_algorithm_19_expired_rrsig", "bogus"),
        ("dnssec_algorithm_18_expired_dnskey", "bogus"),
        ("dnssec_algorithm_19_expired_dnskey", "bogus"),
        ("dnssec_algorithm_18_bad_dnskey_rrsig", "bogus"),
        ("dnssec_algorithm_19_bad_dnskey_rrsig", "bogus"),
        ("dnssec_algorithm_18_missing_dnskey_rrsig", "bogus"),
        ("dnssec_algorithm_19_missing_dnskey_rrsig", "bogus"),
        ("dnssec_algorithm_18_nodata", "nodata"),
        ("dnssec_algorithm_19_nodata", "nodata"),
        ("dnssec_algorithm_18_bad_denial", "bogus_denial"),
        ("dnssec_algorithm_19_bad_denial", "bogus_denial"),
        ("dnssec_algorithm_18_nxdomain", "nxdomain"),
        ("dnssec_algorithm_19_nxdomain", "nxdomain"),
        ("dnssec_algorithm_18_bad_nxdomain", "bogus_denial"),
        ("dnssec_algorithm_19_bad_nxdomain", "bogus_denial"),
        ("dnssec_dual_valid", "secure"),
        ("dnssec_dual_classical_leaf_bad", "secure"),
        ("dnssec_dual_pq_leaf_bad", "secure"),
        ("dnssec_dual_both_leaf_bad", "bogus"),
        ("dnssec_dual_pq_only_valid", "secure"),
        ("dnssec_dual_pq_only_bad_dnskey", "bogus"),
        ("dnssec_unsupported_ds_16", "insecure"),
        ("dnssec_unsupported_ds_17", "insecure"),
        ("dnssec_unsupported_ds_18", "bogus"),
        ("dnssec_unsupported_ds_19", "bogus"),
        ("dnssec_mixed_ds_16", "secure"),
        ("dnssec_mixed_ds_17", "secure"),
        ("dnssec_mixed_ds_18", "secure"),
        ("dnssec_mixed_ds_19", "secure"),
        ("dnssec_unsupported_rrsig_16", "bogus"),
        ("dnssec_unsupported_rrsig_17", "bogus"),
        ("dnssec_unsupported_rrsig_18", "bogus"),
        ("dnssec_unsupported_rrsig_19", "bogus"),
    ];
    let mut summaries = Vec::new();
    for (index, (workload, disposition)) in cases.into_iter().enumerate() {
        let pq_algorithm = if workload.starts_with("dnssec_algorithm_19") {
            19
        } else {
            18
        };
        let case_dir = run.join(workload);
        fs::create_dir(&case_dir).unwrap();
        let peer_trace = case_dir.join("peer.jsonl");
        let mut peer = Process(
            Command::new(&peer_binary)
                .arg(&outer_ns)
                .args(["--daemon-peer", "validation", workload])
                .arg(&case_dir)
                .stdout(Stdio::from(File::create(&peer_trace).unwrap()))
                .stderr(Stdio::from(
                    File::create(case_dir.join("peer.stderr")).unwrap(),
                ))
                .spawn()
                .unwrap(),
        );
        let key = wait_for_key(&case_dir.join("key"), &mut peer);
        let config = case_dir.join("resolver.json");
        fs::write(
            &config,
            json!({
                "views": [{"clients":"127.0.0.0/8", "default":{
                    "mode":"udp", "address":"127.0.0.12:8854", "source":"127.0.0.22",
                    "validate":true, "fixture_key":key
                }}]
            })
            .to_string(),
        )
        .unwrap();
        let (mut daemon, listener) = start_daemon(&config, &case_dir);
        fs::write(
            case_dir.join("process.json"),
            json!({
                "peer_process":peer.0.id(), "daemon_process":daemon.0.id(),
                "listener":listener.to_string()
            })
            .to_string(),
        )
        .unwrap();
        let socket = UdpSocket::bind("127.0.0.31:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut observations = Vec::new();
        for (offset, cd) in [(0u16, false), (1, true)] {
            let mut query = Message::new(
                0x4400 + index as u16 * 2 + offset,
                MessageType::Query,
                OpCode::Query,
            );
            query.metadata.recursion_desired = true;
            query.metadata.checking_disabled = cd;
            query.add_query(hickory_proto::op::Query::query(
                hickory_proto::rr::Name::from_ascii(if workload.ends_with("nxdomain") {
                    "absent.lab.example.com."
                } else {
                    NAME
                })
                .unwrap(),
                RecordType::A,
            ));
            let mut edns = hickory_proto::op::Edns::new();
            edns.set_max_payload(1232);
            edns.set_dnssec_ok(true);
            query.set_edns(edns);
            let query_wire = query.to_vec().unwrap();
            socket.send_to(&query_wire, listener).unwrap();
            let mut bytes = [0; 4096];
            let (size, from) = socket.recv_from(&mut bytes).unwrap();
            assert_eq!(from, listener);
            let udp_reply = Message::from_vec(&bytes[..size]).unwrap();
            let tcp_fallback = udp_reply.metadata.truncation;
            if matches!(
                workload,
                "dnssec_algorithm_18" | "dnssec_algorithm_19" | "dnssec_dual_valid"
            ) {
                assert!(tcp_fallback, "{workload} large answer lacked TCP fallback");
            }
            let reply = if tcp_fallback {
                let mut stream = TcpStream::connect(listener).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let length = u16::try_from(query_wire.len()).unwrap();
                stream.write_all(&length.to_be_bytes()).unwrap();
                stream.write_all(&query_wire).unwrap();
                let mut length = [0; 2];
                stream.read_exact(&mut length).unwrap();
                let mut response = vec![0; usize::from(u16::from_be_bytes(length))];
                stream.read_exact(&mut response).unwrap();
                Message::from_vec(&response).unwrap()
            } else {
                udp_reply
            };
            assert_eq!(reply.metadata.id, query.metadata.id, "{workload} CD={cd}");
            assert_eq!(reply.queries, query.queries, "{workload} CD={cd}");
            assert_eq!(reply.metadata.checking_disabled, cd, "{workload}");
            let answer_types: Vec<_> = reply
                .answers
                .iter()
                .map(|record| u16::from(record.record_type()))
                .collect();
            let authority_types: Vec<_> = reply
                .authorities
                .iter()
                .map(|record| u16::from(record.record_type()))
                .collect();
            let answer_algorithms: Vec<_> = reply
                .answers
                .iter()
                .filter_map(|record| record.try_borrow::<RRSIG>())
                .map(|signature| u8::from(signature.data().input().algorithm))
                .collect();
            let denial_algorithms: Vec<_> = reply
                .authorities
                .iter()
                .filter_map(|record| record.try_borrow::<RRSIG>())
                .map(|signature| u8::from(signature.data().input().algorithm))
                .collect();
            let errors = ede(&reply);
            let rcode = u16::from(reply.metadata.response_code);
            let ad = reply.metadata.authentic_data;
            if workload.starts_with("dnssec_dual_") {
                eprintln!(
                    "{workload} CD={cd} rcode={rcode} AD={ad} TC={tcp_fallback} answer algorithms={answer_algorithms:?} EDE={errors:?}"
                );
            }
            match (disposition, cd) {
                ("secure", false) => {
                    assert_eq!(rcode, 0, "{workload}: reply {reply:?}; EDE {errors:?}");
                    assert!(ad, "{workload} supported algorithm did not validate");
                    assert!(
                        answer_types.contains(&1) && answer_types.contains(&46),
                        "{workload}: answer types {answer_types:?}; reply {reply:?}"
                    );
                    assert!(errors.iter().all(|error| error["code"] != 6));
                    if workload.starts_with("dnssec_dual_") {
                        assert!(answer_algorithms.contains(&15), "{workload} lost Ed25519");
                        assert!(answer_algorithms.contains(&18), "{workload} lost ML-DSA-44");
                    }
                }
                ("insecure", false) => {
                    assert_eq!(rcode, 0, "{workload}");
                    assert!(!ad, "{workload} unsupported-only DS became secure");
                    assert!(answer_types.contains(&1));
                    assert!(errors.iter().all(|error| error["code"] != 6));
                }
                ("bogus", false) => {
                    assert_eq!(rcode, u16::from(ResponseCode::ServFail), "{workload}");
                    assert!(!ad, "{workload} unsupported RRSIG became secure");
                    assert!(
                        errors.iter().any(|error| error["code"] == 6),
                        "{workload} EDE"
                    );
                }
                ("nodata", false) | ("nxdomain", false) => {
                    assert_eq!(
                        rcode,
                        u16::from(if disposition == "nxdomain" {
                            ResponseCode::NXDomain
                        } else {
                            ResponseCode::NoError
                        }),
                        "{workload}: reply {reply:?}; EDE {errors:?}"
                    );
                    assert!(ad, "{workload} signed denial did not validate");
                    assert!(
                        !answer_types.contains(&1),
                        "{workload} returned an A answer"
                    );
                    assert!(authority_types.contains(&47), "{workload} omitted NSEC");
                    assert!(
                        denial_algorithms.contains(&pq_algorithm),
                        "{workload} omitted algorithm-{pq_algorithm} proof"
                    );
                    assert!(errors.iter().all(|error| error["code"] != 6));
                }
                ("bogus_denial", false) => {
                    assert_eq!(rcode, u16::from(ResponseCode::ServFail), "{workload}");
                    assert!(!ad, "{workload} corrupted proof became secure");
                    assert!(
                        errors.iter().any(|error| error["code"] == 6),
                        "{workload} EDE"
                    );
                }
                (_, true) => {
                    assert_eq!(
                        ad,
                        matches!(disposition, "secure" | "nodata" | "nxdomain"),
                        "CD query authentication state for {workload}"
                    );
                    assert_ne!(rcode, u16::from(ResponseCode::ServFail), "{workload} CD");
                    assert_eq!(
                        rcode,
                        u16::from(if workload.ends_with("nxdomain") {
                            ResponseCode::NXDomain
                        } else {
                            ResponseCode::NoError
                        }),
                        "{workload} CD response code"
                    );
                    if matches!(disposition, "nodata" | "nxdomain" | "bogus_denial") {
                        assert!(authority_types.contains(&47), "{workload} CD omitted NSEC");
                        assert!(
                            denial_algorithms.contains(&pq_algorithm),
                            "{workload} CD omitted algorithm-{pq_algorithm} proof"
                        );
                    }
                }
                _ => unreachable!(),
            }
            thread::sleep(Duration::from_millis(20));
            let peer_queries = trace(&peer_trace);
            let expected_peer_queries = match workload {
                "dnssec_algorithm_18_expired_rrsig" | "dnssec_algorithm_19_expired_rrsig" if cd => {
                    14
                }
                "dnssec_algorithm_18_nodata"
                | "dnssec_algorithm_18_nxdomain"
                | "dnssec_algorithm_19_nodata"
                | "dnssec_algorithm_19_nxdomain" => 10,
                "dnssec_algorithm_18_bad_denial" | "dnssec_algorithm_19_bad_denial" => 12,
                "dnssec_algorithm_18_bad_nxdomain" | "dnssec_algorithm_19_bad_nxdomain" => 14,
                "dnssec_algorithm_18"
                | "dnssec_algorithm_19"
                | "dnssec_algorithm_18_invalid"
                | "dnssec_algorithm_19_invalid"
                | "dnssec_algorithm_18_expired_rrsig"
                | "dnssec_algorithm_19_expired_rrsig"
                | "dnssec_algorithm_18_expired_dnskey"
                | "dnssec_algorithm_19_expired_dnskey"
                | "dnssec_algorithm_18_bad_dnskey_rrsig"
                | "dnssec_algorithm_19_bad_dnskey_rrsig"
                | "dnssec_algorithm_18_missing_dnskey_rrsig"
                | "dnssec_algorithm_19_missing_dnskey_rrsig" => 10,
                "dnssec_dual_valid"
                | "dnssec_dual_classical_leaf_bad"
                | "dnssec_dual_pq_leaf_bad"
                | "dnssec_dual_both_leaf_bad"
                | "dnssec_dual_pq_only_valid"
                | "dnssec_dual_pq_only_bad_dnskey" => 10,
                _ => 8,
            };
            assert_eq!(
                peer_queries.len(),
                expected_peer_queries,
                "{workload} CD={cd} peer work"
            );
            assert!(
                peer_queries
                    .iter()
                    .all(|entry| entry["source"] == "127.0.0.22" && entry["do"] == true),
                "{workload} peer source/DO mismatch: {peer_queries:?}"
            );
            observations.push(json!({
                "cd":cd, "rcode":rcode, "ad":ad, "answer_types":answer_types,
                "authority_types":authority_types,"denial_algorithms":denial_algorithms,
                "ede":errors, "peer_queries":peer_queries.len(), "tcp_fallback":tcp_fallback
            }));
        }
        assert!(
            peer.0.try_wait().unwrap().is_none(),
            "{workload} peer exited"
        );
        daemon.0.kill().unwrap();
        daemon.0.wait().unwrap();
        summaries
            .push(json!({"workload":workload,"expected":disposition,"observations":observations}));
    }
    assert_eq!(committed_source(&root), commit);
    assert_eq!(isolated_loopback(&root, &outer_ns), namespace);
    fs::write(
        run.join("summary.json"),
        json!({
            "case":"S05-PQ-DNSSEC-001", "source_commit":commit,
            "test_binary_sha256":digest(&std::env::current_exe().unwrap()),
            "daemon_binary_sha256":digest(Path::new(DAEMON)),
            "peer_binary_sha256":digest(&peer_binary),
            "cases":summaries
        })
        .to_string(),
    )
    .unwrap();
    println!("S05-PQ-DNSSEC-001 observations: {}", run.display());
}
