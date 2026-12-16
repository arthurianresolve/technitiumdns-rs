use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

use tdns_policy::selector::{GroupSelector, ListenerContext, ListenerRule};

const IPV6_INPUTS: &str = include_str!("../../../evidence/s04/advanced-select-ipv6-inputs.json");
const IPV6_REFERENCE: &str =
    include_str!("../../../evidence/s04/advanced-select-ipv6-reference.json");

#[derive(serde::Deserialize)]
struct Inputs {
    snapshots: Vec<String>,
    listener_rules: Vec<Rule>,
    client_rules: BTreeMap<String, String>,
    queries: Vec<Case>,
}

#[derive(serde::Deserialize)]
struct Rule {
    kind: String,
    address: String,
    port: u16,
    group: String,
}

impl Rule {
    fn compile(&self) -> (ListenerRule, &str) {
        let rule = match self.kind.as_str() {
            "ip" => ListenerRule::Socket(socket(&self.address, self.port)),
            "host" => ListenerRule::Host {
                name: self.address.clone(),
                port: self.port,
            },
            _ => panic!("unknown fixture listener kind"),
        };
        (rule, &self.group)
    }
}

#[derive(serde::Deserialize)]
struct Case {
    id: String,
    client: IpAddr,
    ip: Option<String>,
    port: Option<u16>,
    host: Option<String>,
    doh: Option<String>,
}

#[derive(serde::Deserialize)]
struct Reference {
    selections: Vec<Selection>,
}

#[derive(serde::Deserialize)]
struct Selection {
    snapshot: String,
    id: String,
    group: Option<String>,
}

#[test]
fn advanced_selector_matches_all_pinned_listener_and_client_groups() {
    replay(
        include_str!("../../../evidence/s04/advanced-select-inputs.json"),
        include_str!("../../../evidence/s04/advanced-select-reference.json"),
        None,
    );
}

#[test]
fn scoped_ipv6_listener_matches_pinned_reference() {
    replay(IPV6_INPUTS, IPV6_REFERENCE, None);
}

#[test]
#[ignore = "single-invocation probe for the optional listener decision collector"]
fn observe_scoped_ipv6_listener() {
    let case = std::env::var("TDNS_LISTENER_DECISION_CASE").unwrap();
    replay(IPV6_INPUTS, IPV6_REFERENCE, Some(&case));
}

fn socket(address: &str, port: u16) -> SocketAddr {
    if address.contains(':') {
        format!("[{address}]:{port}").parse().unwrap()
    } else {
        SocketAddr::new(address.parse().unwrap(), port)
    }
}

fn replay(inputs: &str, reference: &str, only: Option<&str>) {
    let inputs: Inputs = serde_json::from_str(inputs).unwrap();
    let reference: Reference = serde_json::from_str(reference).unwrap();
    let mut observed = reference.selections.iter();
    let mut executed = 0;
    for snapshot in &inputs.snapshots {
        let mut listeners: Vec<_> = inputs.listener_rules.iter().map(Rule::compile).collect();
        match snapshot.as_str() {
            "wildcard-first" => {}
            "exact-first" => listeners.reverse(),
            _ => panic!("unexpected fixture snapshot"),
        }
        let networks = inputs
            .client_rules
            .iter()
            .map(|(network, group)| (network.parse().unwrap(), group.as_str()))
            .collect();
        let selector = GroupSelector::new(listeners, networks);
        for case in &inputs.queries {
            let expected = observed.next().unwrap();
            assert_eq!((&expected.snapshot, &expected.id), (snapshot, &case.id));
            if only.is_some_and(|id| id != case.id) {
                continue;
            }
            let doh = case
                .doh
                .as_ref()
                .map(|uri| uri.parse::<http::Uri>().unwrap());
            let listener = ListenerContext {
                doh: doh
                    .as_ref()
                    .map(|uri| (uri.host().unwrap(), uri.port_u16().unwrap_or(443))),
                domain: case.host.as_deref().zip(case.port),
                socket: case
                    .ip
                    .as_deref()
                    .zip(case.port)
                    .map(|(address, port)| socket(address, port)),
            };
            let actual_socket = listener.socket;
            let group = selector.select(listener, case.client).copied();
            assert_eq!(group, expected.group.as_deref(), "{snapshot}/{}", case.id);
            if only.is_some() {
                let [rule] = inputs.listener_rules.as_slice() else {
                    panic!("expected one configured listener");
                };
                let (ListenerRule::Socket(configured), _) = rule.compile() else {
                    panic!("expected a socket listener");
                };
                println!(
                    "listener-decision {}",
                    serde_json::json!({"case": case.id, "snapshot": snapshot, "group": group,
                        "configured": configured.to_string(), "listener": actual_socket.unwrap().to_string(),
                        "client": case.client.to_string()})
                );
            }
            executed += 1;
        }
    }
    assert!(observed.next().is_none());
    if only.is_some() {
        assert_eq!(executed, 1);
    }
}
