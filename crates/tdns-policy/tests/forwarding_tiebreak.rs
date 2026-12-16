use std::{
    cell::Cell,
    net::{IpAddr, Ipv4Addr},
};

use tdns_config::forwarding::ForwardingConfig;
use tdns_policy::forwarding::{
    ForwardGroup, ForwardRule, ForwardTarget, ForwardTransport, ForwardingPolicy,
};

fn target(endpoint: &str) -> ForwardTarget {
    ForwardTarget {
        transport: ForwardTransport::Udp,
        endpoint: endpoint.into(),
        validate_dnssec: false,
    }
}

fn policy(rules: &[(&str, &str)]) -> ForwardingPolicy {
    let rules = rules
        .iter()
        .map(|(domain, endpoint)| {
            ForwardRule::new(vec![(*domain).into()], vec![target(endpoint)]).unwrap()
        })
        .collect();
    let group = ForwardGroup {
        name: "primary".into(),
        enabled: true,
        rules,
        upstream_files: Vec::new(),
    };
    ForwardingPolicy::new(vec![("127.0.0.0/8".parse().unwrap(), 0)], vec![group]).unwrap()
}

fn selected_rule(policy: &ForwardingPolicy, name: &str) -> Option<String> {
    let labels: Vec<&[u8]> = if name.is_empty() {
        Vec::new()
    } else {
        name.split('.').map(str::as_bytes).collect()
    };
    policy
        .select(IpAddr::V4(Ipv4Addr::LOCALHOST), &labels, || false)
        .map(|route| route.rule.to_string())
}

#[test]
fn longer_exact_rule_beats_the_catch_all_in_either_order() {
    // Control: this already works, so a failure below is specific to length one.
    for rules in [
        [("*", "127.0.0.1:1"), ("ab", "127.0.0.1:2")],
        [("ab", "127.0.0.1:2"), ("*", "127.0.0.1:1")],
    ] {
        assert_eq!(selected_rule(&policy(&rules), "ab").as_deref(), Some("ab"));
    }
}

#[test]
fn one_character_exact_rule_and_catch_all_tie_in_declaration_order() {
    for (rules, winner) in [
        ([("*", "127.0.0.1:1"), ("a", "127.0.0.1:2")], "*"),
        ([("a", "127.0.0.1:2"), ("*", "127.0.0.1:1")], "a"),
    ] {
        assert_eq!(
            selected_rule(&policy(&rules), "a").as_deref(),
            Some(winner),
            "rules {rules:?}"
        );
    }
}

#[test]
fn legacy_import_reports_invalid_domains_and_keeps_valid_neighbors() {
    let domains = vec!["a..b".into(), "valid.example".into(), "bücher.de".into()];
    assert!(ForwardRule::new(domains.clone(), vec![target("127.0.0.1:1")]).is_none());
    assert!(ForwardRule::from_legacy(domains.clone(), vec![target("")]).is_none());
    let (rule, skipped) = ForwardRule::from_legacy(domains, vec![target("127.0.0.1:1")]).unwrap();
    assert_eq!(skipped, [0, 2]);
    let group = ForwardGroup {
        name: "primary".into(),
        enabled: true,
        rules: vec![rule],
        upstream_files: Vec::new(),
    };
    let policy =
        ForwardingPolicy::new(vec![("127.0.0.0/8".parse().unwrap(), 0)], vec![group]).unwrap();
    assert_eq!(
        selected_rule(&policy, "valid.example").as_deref(),
        Some("valid.example")
    );
    assert_eq!(selected_rule(&policy, "other.example"), None);
}

#[test]
fn one_character_exact_rule_does_not_capture_other_names() {
    let both = policy(&[("*", "127.0.0.1:1"), ("a", "127.0.0.1:2")]);
    assert_eq!(selected_rule(&both, "b").as_deref(), Some("*"));
}

#[test]
fn wildcard_excludes_its_apex_and_exact_rule_includes_descendants() {
    // S05-FORWARD-001: forwarding-inputs and forwarding-multi-pattern reference.
    let rules = policy(&[
        ("*.lab.example.com", "127.0.0.1:1"),
        ("lab.example.com", "127.0.0.1:2"),
    ]);
    assert_eq!(
        selected_rule(&rules, "lab.example.com").as_deref(),
        Some("lab.example.com")
    );
    assert_eq!(
        selected_rule(&rules, "a.lab.example.com").as_deref(),
        Some("*.lab.example.com")
    );
    assert_eq!(selected_rule(&rules, "example.com"), None);

    let exact = policy(&[("x.lab.example.com", "127.0.0.1:1")]);
    assert_eq!(
        selected_rule(&exact, "child.x.lab.example.com").as_deref(),
        Some("x.lab.example.com")
    );
    assert_eq!(selected_rule(&exact, "lab.example.com"), None);

    let nested = ForwardingPolicy::new(
        vec![("127.0.0.0/8".parse().unwrap(), 0)],
        vec![ForwardGroup {
            name: "primary".into(),
            enabled: true,
            rules: vec![
                ForwardRule::new(
                    vec!["x.lab.example.com".into(), "*.x.lab.example.com".into()],
                    vec![target("127.0.0.1:1")],
                )
                .unwrap(),
            ],
            upstream_files: Vec::new(),
        }],
    )
    .unwrap();
    assert_eq!(
        selected_rule(&nested, "a.x.lab.example.com").as_deref(),
        Some("*.x.lab.example.com")
    );
}

#[test]
fn query_case_folds_but_configured_rule_case_is_preserved() {
    // S05-FORWARD-001: forwarding-rule-edges reference.
    let lowercase = policy(&[("mixed.lab.example.com", "127.0.0.1:1")]);
    assert_eq!(
        selected_rule(&lowercase, "MiXeD.LAB.EXAMPLE.COM").as_deref(),
        Some("mixed.lab.example.com")
    );
    let uppercase = policy(&[("MiXeD.lab.example.com", "127.0.0.1:1")]);
    assert_eq!(selected_rule(&uppercase, "mixed.lab.example.com"), None);
}

#[test]
fn empty_rule_matches_only_the_root() {
    // S05-FORWARD-001: forwarding-rule-edges reference.
    let root = policy(&[("", "127.0.0.1:1")]);
    assert_eq!(selected_rule(&root, "").as_deref(), Some(""));
    assert_eq!(selected_rule(&root, "other.example"), None);

    let catch_all_first = policy(&[("*", "127.0.0.1:1"), ("", "127.0.0.1:2")]);
    assert_eq!(selected_rule(&catch_all_first, "").as_deref(), Some("*"));
}

#[test]
fn only_a_selected_nonempty_catch_all_consults_local_authority() {
    // S04-ROUTE-002/003: route decisions and forwarding-inputs reference.
    let calls = Cell::new(0);
    let locally_served = || {
        calls.set(calls.get() + 1);
        true
    };
    let labels: &[&[u8]] = &[b"a"];

    let catch_all = policy(&[("*", "127.0.0.1:1")]);
    assert!(
        catch_all
            .select(IpAddr::V4(Ipv4Addr::LOCALHOST), labels, locally_served)
            .is_none()
    );
    assert_eq!(calls.get(), 1);

    let exact = policy(&[("a", "127.0.0.1:1")]);
    assert!(
        exact
            .select(IpAddr::V4(Ipv4Addr::LOCALHOST), labels, locally_served)
            .is_some()
    );
    assert_eq!(calls.get(), 1);

    let empty = ForwardingPolicy::new(
        vec![("127.0.0.0/8".parse().unwrap(), 0)],
        vec![ForwardGroup {
            name: "primary".into(),
            enabled: true,
            rules: vec![ForwardRule::new(vec!["*".into()], Vec::new()).unwrap()],
            upstream_files: Vec::new(),
        }],
    )
    .unwrap();
    assert!(
        empty
            .select(IpAddr::V4(Ipv4Addr::LOCALHOST), labels, locally_served)
            .is_none()
    );
    assert_eq!(calls.get(), 1);

    assert!(
        catch_all
            .select(
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                labels,
                locally_served
            )
            .is_none()
    );
    assert_eq!(calls.get(), 1);
}

#[test]
fn imported_longest_prefix_keeps_disabled_or_missing_groups_inert() {
    let document = r#"{
      "enableForwarding": @enabled@,
      "networkGroupMap": {"127.0.0.0/8":"primary", "127.0.0.1":"dangling", "127.0.0.2":"disabled"},
      "forwarders": [{"name":"peer","forwarderAddresses":["192.0.2.1"]}],
      "groups": [
        {"name":"primary","forwardings":[{"domains":["*"],"forwarders":["peer"]}]},
        {"name":"disabled","enableForwarding":false,"forwardings":[{"domains":["*"],"forwarders":["peer"]}]}
      ]
    }"#;
    for enabled in [true, false] {
        let document = document.replace("@enabled@", if enabled { "true" } else { "false" });
        let config = ForwardingConfig::read(document.as_bytes()).unwrap();
        let (policy, skipped) = ForwardingPolicy::from_config(config, |_| unreachable!()).unwrap();
        assert!(skipped.is_empty());
        for last in 1..=3 {
            let client = IpAddr::V4(Ipv4Addr::new(127, 0, 0, last));
            let route = policy.select(client, &[b"probe", b"test"], || false);
            assert_eq!(
                route.as_ref().map(|route| route.group),
                (enabled && last == 3).then_some("primary")
            );
        }
    }
}
