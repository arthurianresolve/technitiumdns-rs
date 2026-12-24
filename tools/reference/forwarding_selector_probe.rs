//! Development-only policy replay; copied into a disposable Cargo example.

use std::{cell::Cell, net::IpAddr};

use serde_json::{Value, json};
use tdns_config::forwarding::ForwardingConfig;
use tdns_policy::forwarding::ForwardingPolicy;

fn main() {
    let path = std::env::args()
        .nth(1)
        .expect("supply the reviewed input wrapper");
    let input: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let snapshots = input.as_array().unwrap();
    assert!(!snapshots.is_empty());
    for snapshot in snapshots {
        let document = serde_json::to_vec(&snapshot["document"]).unwrap();
        let config = ForwardingConfig::read(document.as_slice()).unwrap();
        let (policy, _) =
            ForwardingPolicy::from_config(config, |_| unreachable!("no fixture files")).unwrap();
        for query in snapshot["queries"].as_array().unwrap() {
            let name = query["name"].as_str().unwrap();
            let labels: Vec<_> = if name.is_empty() {
                Vec::new()
            } else {
                name.split('.').map(str::as_bytes).collect()
            };
            let checks = Cell::new(0);
            let client: IpAddr = query["client"].as_str().unwrap().parse().unwrap();
            let selected = query["rd"]
                .as_bool()
                .unwrap()
                .then(|| {
                    policy.select(client, &labels, || {
                        checks.set(checks.get() + 1);
                        query["locallyServed"].as_bool().unwrap()
                    })
                })
                .flatten();
            let route = selected.as_ref();
            let targets = route.map(|route| {
                route
                    .targets
                    .iter()
                    .map(|target| {
                        json!({
                            "protocol": format!("{:?}", target.transport),
                            "forwarder": target.endpoint,
                            "validation": target.validate_dnssec,
                        })
                    })
                    .collect::<Vec<_>>()
            });
            println!(
                "{}",
                json!({
                    "fixture": snapshot["fixture"],
                    "snapshot": snapshot["snapshot"], "id": query["id"],
                    "network": route.map(|route| route.network.to_string()),
                    "group": route.map(|route| route.group),
                    "rule": route.map(|route| route.rule.as_ref()),
                    "routes": targets, "local_checks": checks.get(),
                })
            );
        }
    }
}
