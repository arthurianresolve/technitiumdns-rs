use std::net::IpAddr;
use std::num::NonZeroUsize;

use ipnet::IpNet;
use serde_json::Value;
use tdns_cache::{CacheKey, CacheLimits, Namespace, ScopedCache};
use tdns_engine::ecs_cache::{
    ScopeUse, ScopedEntry, UpstreamEcsScope, classify_stored_scope, public_response_scope,
    select_scope,
};

fn scoped_cache() -> ScopedCache<&'static str, String> {
    ScopedCache::new(CacheLimits {
        entries: NonZeroUsize::new(8).unwrap(),
        bytes: NonZeroUsize::new(1024).unwrap(),
    })
}

fn cache_key() -> CacheKey<&'static str> {
    CacheKey {
        question: "ecs.lab.example.com./A/IN",
        namespace: Namespace {
            policy_view: 1,
            route: 1,
            route_generation: 1,
            validation_policy: 1,
            validation_generation: 1,
            policy_generation: 1,
        },
    }
}

#[test]
fn s05_ecs_001_bounded_cache_replays_frozen_overlap_inputs() {
    let inputs: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-inputs.json"
    ))
    .unwrap();
    let reference: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-reference.json"
    ))
    .unwrap();
    for (case, expected) in inputs["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .zip(reference["comparisons"].as_array().unwrap())
    {
        assert_eq!(case["id"], expected["id"]);
        let mut cache = scoped_cache();
        let client: IpAddr = case["query"]["address"].as_str().unwrap().parse().unwrap();
        let source = u8::try_from(case["query"]["source"].as_u64().unwrap()).unwrap();
        let maximum = if client.is_ipv4() { 32 } else { 128 };
        for entry in case["entries"].as_array().unwrap() {
            assert!(cache.insert(
                cache_key(),
                entry["address"].as_str().unwrap().parse().unwrap(),
                u8::try_from(entry["source"].as_u64().unwrap()).unwrap(),
                maximum,
                UpstreamEcsScope::Reported(u8::try_from(entry["scope"].as_u64().unwrap()).unwrap()),
                120,
                1,
                entry["answer"].as_str().unwrap().to_owned(),
            ));
        }
        let hit = cache.lookup(&cache_key(), client, Some(source), 0).unwrap();
        assert_eq!(hit.answer, expected["rfc_address"].as_str().unwrap());
        assert_eq!(
            hit.public_scope.map(u64::from),
            expected["rfc_scope"].as_u64()
        );
        assert_eq!(hit.remaining_ttl, 120);
    }
}

#[test]
fn s05_ecs_001_source_zero_and_global_entries_replay_the_pinned_difference() {
    let inputs: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-zero-coexist-inputs.json"
    ))
    .unwrap();
    let reference: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-zero-coexist-reference.json"
    ))
    .unwrap();
    let cases = inputs["scenarios"].as_array().unwrap();
    let rows = reference["rows"].as_array().unwrap();
    let comparisons = reference["comparisons"].as_array().unwrap();
    assert_eq!((cases.len(), rows.len(), comparisons.len()), (8, 8, 8));
    for ((case, original), expected) in cases.iter().zip(rows).zip(comparisons) {
        assert_eq!(case["id"], original["id"]);
        assert_eq!(case["id"], expected["id"]);
        assert_eq!(original["selected_address"], expected["original_address"]);
        assert_eq!(original["selected_scope"], expected["original_scope"]);
        assert_eq!(
            original["entries"].as_array().unwrap().len(),
            usize::try_from(expected["original_retained_entries"].as_u64().unwrap()).unwrap()
        );
        let mut cache = scoped_cache();
        for entry in case["entries"].as_array().unwrap() {
            assert!(cache.insert(
                cache_key(),
                entry["address"].as_str().unwrap().parse().unwrap(),
                u8::try_from(entry["source"].as_u64().unwrap()).unwrap(),
                32,
                UpstreamEcsScope::Reported(u8::try_from(entry["scope"].as_u64().unwrap()).unwrap()),
                120,
                1,
                entry["answer"].as_str().unwrap().to_owned(),
            ));
        }
        assert_eq!(
            cache.len(),
            usize::try_from(expected["rfc_retained_entries"].as_u64().unwrap()).unwrap()
        );
        let client: IpAddr = case["query"]["address"].as_str().unwrap().parse().unwrap();
        let source = u8::try_from(case["query"]["source"].as_u64().unwrap()).unwrap();
        let hit = cache.lookup(&cache_key(), client, Some(source), 0);
        assert_eq!(
            hit.as_ref().map(|hit| hit.answer.as_str()),
            expected["rfc_address"].as_str()
        );
        assert_eq!(
            hit.and_then(|hit| hit.public_scope.map(u64::from)),
            expected["rfc_scope"].as_u64()
        );
    }
    assert_eq!(
        comparisons
            .iter()
            .filter(|row| row["selection_deviation"] == true)
            .count(),
        3
    );
    assert_eq!(
        comparisons
            .iter()
            .filter(|row| row["scope_deviation"] == true)
            .count(),
        1
    );
    assert_eq!(
        comparisons
            .iter()
            .filter(|row| row["retention_deviation"] == true)
            .count(),
        4
    );
}

#[test]
fn s05_ecs_001_bounded_cache_replays_frozen_exact_source_inputs() {
    let inputs: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-special-inputs.json"
    ))
    .unwrap();
    let reference: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-special-reference.json"
    ))
    .unwrap();
    let maximum = u8::try_from(inputs["max_source"].as_u64().unwrap()).unwrap();
    for (case, expected) in inputs["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .zip(reference["comparisons"].as_array().unwrap())
    {
        assert_eq!(case["id"], expected["id"]);
        let mut cache = scoped_cache();
        let client: IpAddr = case["query"]["address"].as_str().unwrap().parse().unwrap();
        let source = u8::try_from(case["query"]["source"].as_u64().unwrap()).unwrap();
        for entry in case["entries"].as_array().unwrap() {
            assert!(cache.insert(
                cache_key(),
                entry["address"].as_str().unwrap().parse().unwrap(),
                u8::try_from(entry["source"].as_u64().unwrap()).unwrap(),
                maximum,
                UpstreamEcsScope::Reported(u8::try_from(entry["scope"].as_u64().unwrap()).unwrap()),
                120,
                1,
                entry["answer"].as_str().unwrap().to_owned(),
            ));
        }
        let hit = cache.lookup(&cache_key(), client, Some(source), 0);
        assert_eq!(
            hit.as_ref().map(|hit| hit.answer.as_str()),
            expected["rfc_address"].as_str()
        );
        assert_eq!(
            hit.and_then(|hit| hit.public_scope.map(u64::from)),
            expected["rfc_response_scope"].as_u64()
        );
    }
}

#[test]
fn s05_ecs_001_wire_query_exposes_the_exact_source_deviation() {
    let inputs: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-special-wire-inputs.json"
    ))
    .unwrap();
    let reference: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-special-wire-reference.json"
    ))
    .unwrap();
    let source = &inputs["scenarios"][1];
    let original = &reference["rows"][1];
    assert_eq!(source["id"], "special-longer-source");
    assert_eq!(original["id"], source["id"]);
    assert_eq!(original["wire_address"], "192.0.2.24");
    assert_eq!(original["wire_scope"], 24);
    assert_eq!(original["peer_requests"], 0);

    let response = &source["entries"][0];
    let admission = classify_stored_scope(
        u8::try_from(response["source"].as_u64().unwrap()).unwrap(),
        u8::try_from(response["scope"].as_u64().unwrap()).unwrap(),
        u8::try_from(inputs["max_source"].as_u64().unwrap()).unwrap(),
        32,
    )
    .unwrap();
    let entry = ScopedEntry {
        network: format!(
            "{}/{}",
            response["address"].as_str().unwrap(),
            admission.storage_prefix
        )
        .parse()
        .unwrap(),
        use_as: admission.use_as,
        expires_at: 120,
        value: response["answer"].as_str().unwrap(),
    };
    let client = source["query"]["address"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let client_source = u8::try_from(source["query"]["source"].as_u64().unwrap()).unwrap();
    assert!(select_scope(&[entry], client, Some(client_source), 0).is_none());
    assert_eq!(reference["rows"][2]["peer_requests"], 1);
}

#[test]
fn s05_ecs_001_exact_source_entry_does_not_cover_longer_client_source() {
    let inputs: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-special-inputs.json"
    ))
    .unwrap();
    let reference: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-special-reference.json"
    ))
    .unwrap();
    let cases = inputs["scenarios"].as_array().unwrap();
    let comparisons = reference["comparisons"].as_array().unwrap();
    assert_eq!(cases.len(), comparisons.len());
    assert_eq!(cases.len(), 5);
    let max_source = u8::try_from(inputs["max_source"].as_u64().unwrap()).unwrap();
    for (case, expected) in cases.iter().zip(comparisons) {
        assert_eq!(case["id"], expected["id"]);
        let client: IpAddr = case["query"]["address"].as_str().unwrap().parse().unwrap();
        let source = u8::try_from(case["query"]["source"].as_u64().unwrap()).unwrap();
        let entries = case["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| {
                let admission = classify_stored_scope(
                    u8::try_from(entry["source"].as_u64().unwrap()).unwrap(),
                    u8::try_from(entry["scope"].as_u64().unwrap()).unwrap(),
                    max_source,
                    32,
                )
                .unwrap();
                let network: IpNet = format!(
                    "{}/{}",
                    entry["address"].as_str().unwrap(),
                    admission.storage_prefix
                )
                .parse()
                .unwrap();
                ScopedEntry {
                    network,
                    use_as: admission.use_as,
                    expires_at: 120,
                    value: (entry["answer"].as_str().unwrap(), admission.reported_scope),
                }
            })
            .collect::<Vec<_>>();
        let selected = select_scope(&entries, client, Some(source), 0);
        assert_eq!(
            selected.map(|entry| entry.value.0),
            expected["rfc_address"].as_str()
        );
        assert_eq!(
            selected.map(|entry| u64::from(entry.network.prefix_len())),
            expected["rfc_storage_prefix"].as_u64()
        );
        assert_eq!(
            selected.and_then(|entry| public_response_scope(
                Some(source),
                UpstreamEcsScope::Reported(entry.value.1)
            )),
            expected["rfc_response_scope"]
                .as_u64()
                .map(|value| value as u8)
        );
        assert_eq!(
            selected.map(|entry| entry.value.0) != expected["original_address"].as_str(),
            expected["selection_deviation"].as_bool().unwrap()
        );
    }
    assert_eq!(
        comparisons
            .iter()
            .filter(|row| row["selection_deviation"] == true)
            .count(),
        1
    );
    assert_eq!(
        comparisons
            .iter()
            .filter(|row| row["response_scope_deviation"] == true)
            .count(),
        1
    );
}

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

#[test]
fn s05_ecs_001_keeps_private_views_out_of_public_response_scope() {
    let reference: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-joint-reference.json"
    ))
    .unwrap();
    let inputs: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-joint-inputs.json"
    ))
    .unwrap();
    let trials = reference["trials"].as_array().unwrap();
    assert_eq!(trials.len(), inputs["trials"].as_array().unwrap().len());
    let source = u8::try_from(inputs["ecs_source"].as_u64().unwrap()).unwrap();
    let mut original_warm_differences = 0;
    for (trial, spec) in trials.iter().zip(inputs["trials"].as_array().unwrap()) {
        assert_eq!(trial["order"], spec["order"]);
        for (cold, warm) in trial["cold"]
            .as_array()
            .unwrap()
            .iter()
            .zip(trial["warm"].as_array().unwrap())
        {
            assert_eq!(cold["view"], warm["view"]);
            assert_eq!(cold["upstream_public_ecs"], false);
            assert_eq!(warm["peer_requests"], 0);
            let intended = public_response_scope(Some(source), UpstreamEcsScope::Absent);
            assert_eq!(intended, Some(0));
            assert_eq!(cold["ecs_scope"].as_u64(), intended.map(u64::from));
            if warm["ecs_scope"].as_u64() != intended.map(u64::from) {
                original_warm_differences += 1;
            }
        }
    }
    assert_eq!(original_warm_differences, 4);
}
