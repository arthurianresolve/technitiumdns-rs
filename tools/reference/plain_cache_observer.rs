// Development-only overlay for the S05-FAILURE-001 late plain reply.
fn observe_plain_cache(state: &State, key: &Key, limits: Limits) -> Option<serde_json::Value> {
    if key.query.name().to_ascii() != "late-plain.lab.example.com." {
        return None;
    }
    let mut complete = key.clone();
    complete.need_signatures = true;
    let mut plain = key.clone();
    plain.need_signatures = false;
    let entry = |key| {
        state.cache.get(key).map(|cached| {
            serde_json::json!({
                "ttl": cached.answer.ttl,
                "requested_signatures": cached.answer.signatures_requested,
                "fresh": cached.fresh(),
                "eligible": cached.eligible(limits),
                "charge": cached.charge,
            })
        })
    };
    Some(serde_json::json!({
        "pid": std::process::id(),
        "publisher_need_signatures": key.need_signatures,
        "entries": state.cache.len(),
        "order": state.order.len(),
        "bytes": state.bytes,
        "flights": state.flights.len(),
        "failures": state.failures.len(),
        "complete": entry(&complete),
        "plain": entry(&plain),
    }))
}
