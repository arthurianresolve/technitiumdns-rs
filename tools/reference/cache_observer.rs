// Development-only source overlay for the two synthetic S05-STALE-ZERO-DENIAL names.
// Capture a bounded value under the lock. Serialize only after releasing it.
fn observe_cache(state: &State, key: &Key, limits: Limits) -> serde_json::Value {
    let entry = state.cache.get(key);
    let request = State::base(key);
    let peers = state.scoped.get(&request).into_iter().flatten();
    let mut entries = Vec::new();
    for scoped in peers.take(3) {
        let cached = &state.cache[&scoped.value];
        let answer = &cached.answer;
        entries.push(serde_json::json!({
            "network": scoped.network.to_string(),
            "ttl": answer.ttl,
            "stale_until_secs": u64::from(answer.ttl) + u64::from(limits.stale_secs),
            "validating": answer.validating,
            "retry": cached.retry.is_some(),
            "fresh": cached.fresh(),
        }));
    }
    entries.sort_by_key(|row| row["network"].to_string());
    serde_json::json!({
        "name": key.query.name().to_ascii(),
        "route": key.route,
        "generation": key.generation,
        "source": key.client_source,
        "outbound": key.ecs.map(|net| net.prefix_len()),
        "exact": entry.is_some(),
        "failure": state.failures.contains_key(key),
        "flight": state.flights.contains_key(key),
        "entries": entries,
    })
}
