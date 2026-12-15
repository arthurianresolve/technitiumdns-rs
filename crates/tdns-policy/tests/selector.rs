use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

use tdns_policy::selector::{GroupSelector, ListenerContext, ListenerRule};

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
            "ip" => ListenerRule::Socket(SocketAddr::new(self.address.parse().unwrap(), self.port)),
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
    ip: Option<IpAddr>,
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
    let inputs: Inputs = serde_json::from_str(include_str!(
        "../../../evidence/s04/advanced-select-inputs.json"
    ))
    .unwrap();
    let reference: Reference = serde_json::from_str(include_str!(
        "../../../evidence/s04/advanced-select-reference.json"
    ))
    .unwrap();
    let mut observed = reference.selections.iter();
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
                    .zip(case.port)
                    .map(|(ip, port)| SocketAddr::new(ip, port)),
            };
            let expected = observed.next().unwrap();
            assert_eq!((&expected.snapshot, &expected.id), (snapshot, &case.id));
            assert_eq!(
                selector.select(listener, case.client).copied(),
                expected.group.as_deref(),
                "{snapshot}/{}",
                case.id
            );
        }
    }
    assert!(observed.next().is_none());
}
