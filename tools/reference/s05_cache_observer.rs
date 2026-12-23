// Development-only overlay. The collector runs synthetic replays in isolated namespaces.
fn observe_s05_cache(
    state: &State,
    key: &Key,
    limits: Limits,
    event: &str,
    hit: Option<&Hit>,
) -> serde_json::Value {
    let mut entries = state
        .cache
        .iter()
        .take(32)
        .map(|(candidate, cached)| {
            let scope = state
                .scoped
                .get(&State::base(candidate))
                .into_iter()
                .flatten()
                .find(|scope| scope.value == *candidate);
            serde_json::json!({
                "name": candidate.query.name().to_ascii(),
                "route": candidate.route,
                "generation": candidate.generation,
                "ecs": candidate.ecs.map(|value| value.to_string()),
                "client_source": candidate.client_source,
                "unchecked": candidate.unchecked,
                "need_signatures": candidate.need_signatures,
                "network": scope.map(|value| value.network.to_string()),
                "scope_use": scope.map(|value| format!("{:?}", value.use_as)),
                "answer_scope": format!("{:?}", cached.answer.ecs_scope),
                "ttl": cached.answer.ttl,
                "positive": cached.answer.positive(),
                "negative_with_soa": cached.answer.negative_with_soa(),
                "fresh": cached.fresh(),
                "eligible": cached.eligible(limits),
                "stale_allowed": cached.answer.stale_allowed,
                "validating": cached.answer.validating,
                "signatures_requested": cached.answer.signatures_requested,
                "retry": cached.retry.is_some(),
                "charge": cached.charge,
                "selected": hit.map(|value| Arc::ptr_eq(&cached.answer, &value.answer)),
            })
        })
        .collect::<Vec<_>>();
    entries.sort_by_key(|value| value.to_string());
    serde_json::json!({
        "pid": std::process::id(),
        "event": event,
        "name": key.query.name().to_ascii(),
        "route": key.route,
        "generation": key.generation,
        "ecs": key.ecs.map(|value| value.to_string()),
        "client_source": key.client_source,
        "unchecked": key.unchecked,
        "need_signatures": key.need_signatures,
        "entries": entries,
        "entry_count": state.cache.len(),
        "scope_count": state.scoped.values().map(Vec::len).sum::<usize>(),
        "failure_count": state.failures.len(),
        "flight_count": state.flights.len(),
        "request_in_flight": state.flights.contains_key(key),
        "bytes": state.bytes,
        "truncated": state.cache.len() > 32,
        "cached": hit.map(|value| value.cached),
    })
}

fn emit_s05_cache(snapshot: serde_json::Value) {
    use std::io::Write;
    if let Some(path) = std::env::var_os("TDNS_SYNTHETIC_CACHE_OBSERVATIONS") {
        let mut output = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .expect("open synthetic cache observation file");
        writeln!(output, "{snapshot}").expect("write synthetic cache observation");
    }
}
