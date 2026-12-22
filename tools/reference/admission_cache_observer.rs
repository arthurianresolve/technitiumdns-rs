// Development-only cache observation for the frozen SOA/EDE admission inputs.
fn observe_admission_cache(
    state: &State,
    key: &Key,
    limits: Limits,
    event: &str,
    hit: Option<&Hit>,
) -> Option<serde_json::Value> {
    let name = key.query.name().to_ascii();
    if !matches!(
        name.as_str(),
        "valid-negative.example."
            | "unrelated-negative.example."
            | "malformed-negative.example."
            | "plain-positive.example."
            | "valid-ede-positive.example."
            | "short-ede-positive.example."
    ) {
        return None;
    }
    let base = State::base(key);
    let entries = state
        .cache
        .iter()
        .filter(|(candidate, _)| State::base(candidate) == base)
        .map(|(candidate, cached)| {
            let diagnostics = cached
                .answer
                .errors
                .iter()
                .map(|option| match option {
                    hickory_resolver::proto::rr::rdata::opt::EdnsOption::Unknown(15, raw) => {
                        serde_json::json!(
                            raw.iter()
                                .map(|byte| format!("{byte:02x}"))
                                .collect::<String>()
                        )
                    }
                    _ => serde_json::json!({"unexpected_option": true}),
                })
                .collect::<Vec<_>>();
            serde_json::json!({
                "ttl": cached.answer.ttl,
                "positive": cached.answer.positive(),
                "negative_with_soa": cached.answer.negative_with_soa(),
                "fresh": cached.fresh(),
                "eligible": cached.eligible(limits),
                "stale_allowed": cached.answer.stale_allowed,
                "validating": cached.answer.validating,
                "need_signatures": candidate.need_signatures,
                "signatures_requested": cached.answer.signatures_requested,
                "ecs": candidate.ecs.map(|network| network.to_string()),
                "client_source": candidate.client_source,
                "retry_set": cached.retry.is_some(),
                "charge": cached.charge,
                "diagnostics_hex": diagnostics,
                "selected_entry_matches": hit.map(|hit| Arc::ptr_eq(&cached.answer, &hit.answer)),
            })
        })
        .collect::<Vec<_>>();
    let failure = state.failures.get(key).map(|failure| {
        serde_json::json!({
            "reason": format!("{:?}", failure.reason),
            "remaining_secs": failure.expires_at.checked_duration_since(Instant::now())
                .map(|remaining| remaining.as_millis().div_ceil(1000)),
        })
    });
    Some(serde_json::json!({
        "pid": std::process::id(),
        "event": event,
        "name": name,
        "route": key.route,
        "generation": key.generation,
        "unchecked": key.unchecked,
        "entries": entries,
        "failure": failure,
        "flights": state.flights.keys().filter(|candidate| State::base(candidate) == base).count(),
        "scopes": state.scoped.get(&base).map_or(0, Vec::len),
        "global_entries": state.cache.len(),
        "global_failures": state.failures.len(),
        "global_flights": state.flights.len(),
        "order": state.order.len(),
        "bytes": state.bytes,
        "cached": hit.map(|hit| hit.cached),
    }))
}
