use std::net::{IpAddr, Ipv4Addr};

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
    let labels: Vec<&[u8]> = name.split('.').map(str::as_bytes).collect();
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
