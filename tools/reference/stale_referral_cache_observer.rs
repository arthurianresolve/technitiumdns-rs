fn observe_stale_referral_cache(
    state: &State,
    key: &Key,
    limits: Limits,
) -> Option<serde_json::Value> {
    if key.query.name().to_ascii() != "referral.lab.example.com." {
        return None;
    }

    let base = State::base(key);
    let mut entries = state
        .cache
        .iter()
        .filter(|(candidate, _)| State::base(candidate) == base)
        .map(|(candidate, cached)| {
            serde_json::json!({
                "need_signatures": candidate.need_signatures,
                "ecs": candidate.ecs.map(|network| network.to_string()),
                "ttl": cached.answer.ttl,
                "bytes": cached.answer.bytes,
                "charge": cached.charge,
                "fresh": cached.fresh(),
                "eligible": cached.eligible(limits),
                "stale_allowed": cached.answer.stale_allowed,
                "validating": cached.answer.validating,
                "signatures_requested": cached.answer.signatures_requested,
                "retry_set": cached.retry.is_some(),
                "retry_active": cached.backoff().is_some(),
            })
        })
        .collect::<Vec<_>>();
    entries.sort_by_key(|entry| entry["need_signatures"].as_bool());

    Some(serde_json::json!({
        "pid": std::process::id(),
        "entries": entries,
        "entry_count": state.cache.keys().filter(|candidate| State::base(candidate) == base).count(),
        "failure_count": state.failures.keys().filter(|candidate| State::base(candidate) == base).count(),
        "flight_count": state.flights.keys().filter(|candidate| State::base(candidate) == base).count(),
        "bytes": state.bytes,
        "order": state.order.len(),
    }))
}
