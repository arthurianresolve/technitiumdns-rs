use std::net::IpAddr;

use ipnet::IpNet;
use serde_json::Value;
use tdns_engine::ecs_cache::{ScopeUse, ScopedEntry, select_scope};

#[test]
fn s05_ecs_001_keeps_rfc_selection_distinct_from_the_pinned_server() {
    let inputs: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-inputs.json"
    ))
    .unwrap();
    let reference: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-reference.json"
    ))
    .unwrap();
    let cases = inputs["scenarios"].as_array().unwrap();
    let comparisons = reference["comparisons"].as_array().unwrap();
    assert_eq!(cases.len(), comparisons.len());
    assert_eq!(cases.len(), 5);
    for (case, expected) in cases.iter().zip(comparisons) {
        assert_eq!(case["id"], expected["id"]);
        let client: IpAddr = case["query"]["address"].as_str().unwrap().parse().unwrap();
        let source = u8::try_from(case["query"]["source"].as_u64().unwrap()).unwrap();
        let entries = case["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| {
                let network: IpNet = format!(
                    "{}/{}",
                    entry["address"].as_str().unwrap(),
                    entry["scope"].as_u64().unwrap()
                )
                .parse()
                .unwrap();
                ScopedEntry {
                    network,
                    use_as: ScopeUse::Covering,
                    expires_at: 120,
                    value: entry["answer"].as_str().unwrap(),
                }
            })
            .collect::<Vec<_>>();
        let selected = select_scope(&entries, client, Some(source), 0).unwrap();
        assert_eq!(selected.value, expected["rfc_address"].as_str().unwrap());
        assert_eq!(
            u64::from(selected.network.prefix_len()),
            expected["rfc_scope"].as_u64().unwrap()
        );
        assert_eq!(
            selected.value != expected["original_address"].as_str().unwrap(),
            expected["deviation"].as_bool().unwrap(),
        );
    }
    assert_eq!(
        comparisons
            .iter()
            .filter(|row| row["deviation"] == true)
            .count(),
        3
    );
}

#[test]
fn s05_ecs_001_skips_expired_scopes_before_selection() {
    let inputs: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-expiry-inputs.json"
    ))
    .unwrap();
    let reference: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-expiry-reference.json"
    ))
    .unwrap();
    let cases = inputs["scenarios"].as_array().unwrap();
    let comparisons = reference["comparisons"].as_array().unwrap();
    assert_eq!(cases.len(), comparisons.len());
    assert_eq!(cases.len(), 2);
    for (case, expected) in cases.iter().zip(comparisons) {
        assert_eq!(case["id"], expected["id"]);
        let client: IpAddr = case["query"]["address"].as_str().unwrap().parse().unwrap();
        let source = u8::try_from(case["query"]["source"].as_u64().unwrap()).unwrap();
        let expired = case["expire_answer"].as_str().unwrap();
        let entries = case["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| {
                let network: IpNet = format!(
                    "{}/{}",
                    entry["address"].as_str().unwrap(),
                    entry["scope"].as_u64().unwrap()
                )
                .parse()
                .unwrap();
                let value = entry["answer"].as_str().unwrap();
                ScopedEntry {
                    network,
                    use_as: ScopeUse::Covering,
                    expires_at: if value == expired { 0 } else { 120 },
                    value,
                }
            })
            .collect::<Vec<_>>();
        let selected = select_scope(&entries, client, Some(source), 0).unwrap();
        assert_eq!(selected.value, expected["rfc_address"].as_str().unwrap());
        assert_eq!(
            u64::from(selected.network.prefix_len()),
            expected["rfc_scope"].as_u64().unwrap()
        );
        assert_eq!(
            Some(selected.value) != expected["original_address"].as_str(),
            expected["deviation"].as_bool().unwrap(),
        );
    }
    assert_eq!(
        comparisons
            .iter()
            .filter(|row| row["deviation"] == true)
            .count(),
        1
    );
}
