//! S04-EXPLAIN-001/002. Compare saved policy checks with the pinned questions
//! and the same original responses used by the live UDP/TCP daemon tests.

use super::*;
use std::fs;
use std::process::Output;
use tdns_policy::refresh::{Fetch, RefreshOutcome};

fn invoke(config: &Path, client: &str, name: &str, kind: &str, flags: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tdnsd"))
        .args(["policy", "check", "--blocking-config"])
        .arg(config)
        .args([
            "--client",
            client,
            "--listener",
            "127.0.0.1:853",
            "--name",
            name,
            "--type",
            kind,
        ])
        .args(flags)
        .output()
        .unwrap()
}

fn check(config: &Path, client: &str, name: &str, kind: &str, flags: &[&str]) -> Value {
    let output = invoke(config, client, name, kind, flags);
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty());
    let json: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["version"], 1);
    assert_eq!(json["scope"], "saved_blocking_policy");
    assert_eq!(json["type"], kind.to_uppercase());
    assert_eq!(json["edns"], flags.contains(&"--edns"));
    for secret in [
        "synthetic-secret",
        "http:",
        "https:",
        "fixture.example",
        "127.0.0.1",
    ] {
        assert!(!json.to_string().contains(secret));
    }
    json
}

fn saved_feed(directory: &Path, feed: &Value, format: FeedFormat, body: &str) {
    fs::create_dir_all(directory).unwrap();
    let url: FeedUrl = feed["url"].as_str().unwrap().parse().unwrap();
    let slot = directory.join(feed["id"].as_str().unwrap());
    let (mut cache, rejected) =
        FeedCache::open_for_source(slot, format, 64 * 1024, url.digest()).unwrap();
    assert!(rejected.is_none());
    assert_eq!(
        cache
            .refresh(
                Fetch::Downloaded {
                    bytes: body.as_bytes(),
                    last_modified: None
                },
                UNIX_EPOCH
            )
            .unwrap(),
        RefreshOutcome::Published
    );
}

fn compare_block(report: &Value, reply: &Message) {
    assert_eq!(report["verdict"], "block");
    assert_eq!(
        report["block"],
        json!({
            "rcode": u16::from(reply.metadata.response_code),
            "answers": reply.answers.len(),
            "ede": ede_report(reply).len(),
        })
    );
}

#[test]
fn s04_explain_001_tied_sources_follow_removal_without_refresh_or_disclosure() {
    let scratch = Scratch::new();
    let path = scratch.0.join("policy.json");
    let feeds = scratch.0.join("feeds");
    let input: Value = serde_json::from_str(include_str!(
        "../../../../evidence/s04/core-report-inputs.json"
    ))
    .unwrap();
    let reference: CapturedReports = serde_json::from_str(include_str!(
        "../../../../evidence/s04/core-report-reference.json"
    ))
    .unwrap();
    let peer = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut config = json!({"cache_directory":"feeds", "reporting":true, "feeds":[]});
    for id in ["alpha", "bravo"] {
        let feed = json!({"id":id, "url":format!("http://{}/{id}?token=synthetic-secret", peer.local_addr().unwrap()), "report_url":format!("https://{id}.fixture.example/public")});
        saved_feed(
            &feeds,
            &feed,
            FeedFormat::Core(Action::Block),
            "||shared.lab.example.com^\n",
        );
        config["feeds"].as_array_mut().unwrap().push(feed);
    }
    let snapshot = || {
        let mut files = fs::read_dir(&feeds)
            .unwrap()
            .map(|file| {
                let file = file.unwrap();
                (
                    file.file_name(),
                    file.metadata().unwrap().modified().unwrap(),
                    fs::read(file.path()).unwrap(),
                )
            })
            .collect::<Vec<_>>();
        files.sort();
        files
    };
    let before = snapshot();
    let queries = input["queries"].as_array().unwrap();
    assert_eq!(queries.len(), reference.reports.len());
    for (query, expected) in queries.iter().zip(reference.reports) {
        let one = query["remove_second_source"].as_bool().unwrap();
        if one {
            config["feeds"].as_array_mut().unwrap().truncate(1);
        }
        fs::write(&path, config.to_string()).unwrap();
        let kind = query["type"].as_str().unwrap();
        let name = query["name"].as_str().unwrap();
        let mut flags = vec![];
        if query["edns"] == true {
            flags.push("--edns");
        }
        let redacted = check(&path, "127.0.0.1", name, kind, &flags);
        assert_eq!(redacted["redacted"], true);
        for key in ["feed_ids", "rule", "group"] {
            assert!(redacted.get(key).is_none());
        }
        for private in ["alpha", "bravo", "lab.example.com"] {
            assert!(!redacted.to_string().contains(private));
        }
        flags.push("--show-rule");
        let detail = check(&path, "127.0.0.1", name, kind, &flags);
        assert_eq!(detail["rule_source"], "core");
        assert_eq!(detail["rule"], "shared.lab.example.com");
        assert_eq!(
            detail["feed_ids"],
            if one {
                json!(["alpha"])
            } else {
                json!(["alpha", "bravo"])
            }
        );
        assert_eq!(redacted["matching_feeds"], if one { 1 } else { 2 });
        assert_eq!(detail["feeds_due_for_refresh"], detail["matching_feeds"]);
        let reply = Message::from_vec(&hex(&expected.packet.udp_hex)).unwrap();
        assert_eq!(query["id"], reply.metadata.id);
        compare_block(&detail, &reply);
        compare_block(&redacted, &reply);
    }
    assert_eq!(snapshot(), before);
    peer.set_nonblocking(true).unwrap();
    assert_eq!(
        peer.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn s04_explain_002_attribution_matches_the_original_group_and_wire_cases() {
    for (input, reference) in [
        (
            include_str!("../../../../evidence/s04/advanced-wire-inputs.json"),
            include_str!("../../../../evidence/s04/advanced-wire-reference.json"),
        ),
        (
            include_str!("../../../../evidence/s04/advanced-regex-inputs.json"),
            include_str!("../../../../evidence/s04/advanced-regex-reference.json"),
        ),
    ] {
        let scratch = Scratch::new();
        let path = scratch.0.join("policy.json");
        let input: Value = serde_json::from_str(input).unwrap();
        let reference: AdvancedWire = serde_json::from_str(reference).unwrap();
        let mut config = input["config"].clone();
        for feed in config["feeds"].as_array_mut().unwrap() {
            let id = feed["id"].as_str().unwrap().to_owned();
            let action = if feed["mode"] == "allow" {
                Action::Allow
            } else {
                Action::Block
            };
            let format = match feed["format"].as_str().unwrap() {
                "advanced_regex" => FeedFormat::AdvancedRegex(action),
                "advanced_hosts" => FeedFormat::AdvancedHosts(action),
                "advanced_adblock" => FeedFormat::AdvancedAdblock,
                other => panic!("unexpected fixture {other}"),
            };
            feed["report_url"] = feed["url"].clone();
            feed["url"] = json!(format!("http://127.0.0.1:1/{id}?access=synthetic-secret"));
            saved_feed(
                &scratch.0.join("feeds"),
                feed,
                format,
                input["feed_bodies"][&id].as_str().unwrap(),
            );
        }
        fs::write(&path, config.to_string()).unwrap();
        let queries = input["queries"].as_array().unwrap();
        assert_eq!(queries.len(), reference.packets.len());
        for (case, query) in reference.packets.iter().zip(queries) {
            assert_eq!(query["id"], case.id);
            let mut flags = vec!["--show-rule"];
            if query["edns"] == true {
                flags.push("--edns");
            }
            let report = check(
                &path,
                query["client"].as_str().unwrap(),
                query["name"].as_str().unwrap(),
                query["type"].as_str().unwrap(),
                &flags,
            );
            assert_eq!(report["group"], case.group);
            assert_eq!(report["selector"], "client_network");
            if let Some(reply) = &case.response_hex {
                compare_block(&report, &Message::from_vec(&hex(reply)).unwrap());
            } else {
                assert_eq!(
                    report["verdict"],
                    if case.allowed { "allow" } else { "pass" }
                );
                assert!(report["block"].is_null());
            }
            let (source, id, rule) = match case.id {
                401..=410 => ("explicit_domain", None, "policy.lab.example.com"),
                411 => ("explicit_domain", None, "safe.policy.lab.example.com"),
                412..=414 | 422 => ("hosts", Some("hosts"), "shared.lab.example.com"),
                415 => ("adblock", Some("adblock"), "safe.shared.lab.example.com"),
                416 => ("hosts", Some("allow"), "allowed.shared.lab.example.com"),
                417 | 514 => ("adblock", Some("adblock"), "only-adblock.lab.example.com"),
                418 | 419 => ("hosts", Some("second"), "shared.lab.example.com"),
                501..=503 | 515 | 516 => ("explicit_regex", None, r"^AD[0-9]+\."),
                504..=506 => ("regex_feed", Some("regex"), r"^FEED[0-9]+\."),
                507 => (
                    "explicit_regex",
                    None,
                    r"^safe[0-9]+\.ads\.lab\.example\.com$",
                ),
                508 => (
                    "regex_feed",
                    Some("regex-allow"),
                    r"^allowfeed\.feed[0-9]+\.",
                ),
                509 => (
                    "adblock",
                    Some("adblock"),
                    "safe-adblock.ads.lab.example.com",
                ),
                510 => ("hosts", Some("hosts"), "host-override.lab.example.com"),
                511 => ("explicit_domain", None, "explicit-override.lab.example.com"),
                512 => ("explicit_regex", None, r"^overlap\."),
                513 => ("regex_feed", Some("regex"), r"^only-regex\."),
                518 => ("regex_feed", Some("regex-backup"), r"^backup-marker\."),
                420 | 421 | 517 => {
                    assert!(report["rule_source"].is_null() && report["rule"].is_null());
                    continue;
                }
                id => panic!("missing attribution for {id}"),
            };
            assert_eq!(report["rule_source"], source, "case {}", case.id);
            assert_eq!(report["rule"], rule, "case {}", case.id);
            assert_eq!(report["feed_ids"], json!(id.as_slice()), "case {}", case.id);
        }
    }
}

fn local_policy(scratch: &Scratch) -> PathBuf {
    let path = scratch.0.join("policy.json");
    let config = json!({
        "cache_directory":"missing",
        "advanced":{
            "listeners":[
                {"endpoint":{"host":"tls.example","port":853},"group":"private_tls"},
                {"endpoint":{"host":"web.example","port":443},"group":"private_web"},
                {"endpoint":"127.0.0.1:853","group":"private_socket"}
            ],
            "networks":[
                {"network":"127.0.0.0/8","group":"private_network"},
                {"network":"::1/128","group":"disabled"}
            ],
            "groups":[
                {"name":"private_network","allow":["safe.lab.example"]},
                {"name":"private_socket","block":["lab.example"],"allow":["exception.lab.example"]},
                {"name":"private_tls","block_regex":["^secret[0-9]+[.]"]},
                {"name":"private_web","block":["lab.example"]},
                {"name":"disabled","enabled":false,"block":["lab.example"]}
            ]
        }
    });
    fs::write(&path, config.to_string()).unwrap();
    path
}

#[test]
fn s04_explain_002_listener_precedence_and_ds_network_exception() {
    let scratch = Scratch::new();
    let path = local_policy(&scratch);
    let resolve = |kind, flags: &[&str]| check(&path, "127.0.0.1", "safe.lab.example", kind, flags);
    let socket = resolve("A", &["--show-rule"]);
    assert_eq!(socket["verdict"], "block");
    assert_eq!(socket["selector"], "socket");
    assert_eq!(socket["group"], "private_socket");
    let network = resolve("DS", &["--show-rule"]);
    assert_eq!(network["verdict"], "allow");
    assert_eq!(network["selector"], "client_network");
    assert_eq!(network["group"], "private_network");
    let ds = check(
        &path,
        "127.0.0.1",
        "exception.lab.example",
        "DS",
        &["--show-rule"],
    );
    assert_eq!(ds["verdict"], "block");
    assert_eq!(ds["rule"], "lab.example");
    for transport in ["dot", "doq"] {
        let flags = ["--transport", transport, "--listener-name", "TLS.example"];
        let report = check(&path, "127.0.0.1", "secret32.lab.example", "a", &flags);
        assert_eq!(report["verdict"], "block");
        assert_eq!(report["selector"], "tls_name");
        assert_eq!(report["rule_source"], "explicit_regex");
        assert!(!report.to_string().contains("secret"));
        assert!(!report.to_string().contains("private_tls"));
        assert!(report.get("group").is_none());
    }
    for transport in ["doh2", "doh3"] {
        for (host, group, selector) in [
            ("web.example", "private_web", "https_authority"),
            ("web.example:443", "private_web", "https_authority"),
            ("web.example:853", "private_socket", "socket"),
            ("web.example:8443", "private_network", "client_network"),
        ] {
            let report = resolve(
                "A",
                &[
                    "--transport",
                    transport,
                    "--listener-name",
                    host,
                    "--show-rule",
                ],
            );
            assert_eq!(report["group"], group);
            assert_eq!(report["selector"], selector);
        }
    }
    let disabled = check(
        &path,
        "::1",
        "lab.example",
        "A",
        &[
            "--transport",
            "doh2",
            "--listener-name",
            "other.example",
            "--show-rule",
        ],
    );
    assert_eq!(disabled["group_enabled"], false);
    assert_eq!(disabled["verdict"], "pass");
    let denied = check(&path, "192.0.2.1", "lab.example", "A", &["--show-rule"]);
    assert_eq!(denied["verdict"], "client_denied");
    assert!(denied["rule"].is_null() && denied["group"].is_null());
    assert_eq!(resolve("ANY", &[])["verdict"], "truncate");
    assert_eq!(resolve("ANY", &["--transport", "tcp"])["verdict"], "block");
    assert!(!scratch.0.join("missing").exists());
}

#[test]
fn s04_explain_002_supplied_cnames_stop_at_first_exception_or_block() {
    let scratch = Scratch::new();
    let path = local_policy(&scratch);
    for (first, target, verdict, checked, rule) in [
        ("start.example", "middle.example", "block", 2, "lab.example"),
        (
            "start.example",
            "exception.lab.example",
            "allow",
            1,
            "exception.lab.example",
        ),
        ("start.example", "lab.example", "block", 1, "lab.example"),
        (
            "exception.lab.example",
            "lab.example",
            "allow",
            0,
            "exception.lab.example",
        ),
    ] {
        let report = check(
            &path,
            "127.0.0.1",
            first,
            "AAAA",
            &[
                "--cname",
                target,
                "--cname",
                "last.lab.example.",
                "--show-rule",
            ],
        );
        assert_eq!(report["verdict"], verdict);
        assert_eq!(report["targets_checked"], checked);
        assert_eq!(report["rule"], rule);
    }
}

#[test]
fn s04_explain_001_missing_rejected_or_changed_sources_never_report_a_pass() {
    let scratch = Scratch::new();
    let path = scratch.0.join("policy.json");
    let feeds = scratch.0.join("feeds");
    let mut config = json!({"cache_directory":"feeds", "feeds":[{"id":"private_id","url":"http://127.0.0.1:1/path?token=synthetic-secret"}]});
    let failure = |config: &Value, message: &str| {
        fs::write(&path, config.to_string()).unwrap();
        let result = invoke(&path, "127.0.0.1", "no-match.example", "A", &[]);
        assert_eq!(result.status.code(), Some(1));
        assert!(result.stdout.is_empty());
        let stderr = String::from_utf8(result.stderr).unwrap();
        assert!(stderr.contains(message), "{stderr}");
        for hidden in [
            "private_id",
            "synthetic-secret",
            "no-match.example",
            "127.0.0.1",
        ] {
            assert!(!stderr.contains(hidden));
        }
    };
    failure(&config, "missing saved feed");
    assert!(!feeds.exists());
    saved_feed(
        &feeds,
        &config["feeds"][0],
        FeedFormat::Core(Action::Block),
        "blocked.example\n",
    );
    let cached = fs::read_dir(&feeds)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    fs::write(&cached, "synthetic-secret").unwrap();
    failure(&config, "rejected saved feed");
    assert_eq!(fs::read_to_string(&cached).unwrap(), "synthetic-secret");
    config["feeds"][0]["mode"] = json!("allow");
    failure(&config, "missing saved feed");
    config["feeds"][0]["url"] = json!("https://user:synthetic-secret@fixture.example/hosts");
    failure(&config, "cannot read or validate");
}

#[test]
fn s04_explain_002_rejects_ambiguous_names_transfers_and_invalid_listener_metadata() {
    let scratch = Scratch::new();
    let path = local_policy(&scratch);
    let rejected = |name: &str, kind: &str, flags: &[&str]| {
        let result = invoke(&path, "127.0.0.1", name, kind, flags);
        assert!(!result.status.success(), "{result:?}");
        assert!(result.stdout.is_empty());
        assert!(
            !String::from_utf8(result.stderr)
                .unwrap()
                .contains("synthetic-secret")
        );
    };
    for kind in ["AXFR", "IXFR", "OPT", "RRSIG", "TSIG", "TYPE65281", "bogus"] {
        rejected("lab.example", kind, &[]);
    }
    for name in [
        "",
        "a..example",
        "a...",
        "a\\.example",
        "bad name",
        &"z".repeat(64),
        &vec!["z".repeat(63); 4].join("."),
    ] {
        rejected(name, "A", &[]);
    }
    for flags in [
        &["--edns", "--edns"][..],
        &["--client", "127.0.0.2"],
        &["--cname", "bad..example"],
        &["--listener-name", "synthetic-secret"],
        &["--transport", "dot", "--listener-name", "addr.example:853"],
        &[
            "--transport",
            "doh2",
            "--listener-name",
            "synthetic-secret@web.example",
        ],
        &[
            "--transport",
            "doh3",
            "--listener-name",
            "web.example:65536",
        ],
        &["--transport", "doh3", "--listener-name", "web.example:0"],
        &["--upstream-udp", "127.0.0.1:53"],
    ] {
        rejected("lab.example", "A", flags);
    }
    rejected(
        "lab.example",
        "A",
        &["--cname", "target.example"].repeat(17),
    );
}

#[test]
fn s04_explain_002_invalid_os_arguments_do_not_expose_input() {
    use std::os::unix::ffi::OsStrExt;
    let result = Command::new(env!("CARGO_BIN_EXE_tdnsd"))
        .args(["policy", "check", "--name"])
        .arg(std::ffi::OsStr::from_bytes(b"synthetic-secret\xff"))
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(2));
    assert!(result.stdout.is_empty());
    assert_eq!(result.stderr, b"tdnsd: expected UTF-8 policy arguments\n");
}
