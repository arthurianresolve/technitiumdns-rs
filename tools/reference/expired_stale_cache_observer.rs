fn expired_stale_snapshot(state: &State, key: &Key, limits: Limits) -> serde_json::Value {
    let entry = state.cache.get(key).map(|cached| {
        serde_json::json!({
            "ttl": cached.answer.ttl,
            "fresh": cached.fresh(),
            "eligible": cached.eligible(limits),
            "charge": cached.charge,
            "retry_set": cached.retry.is_some(),
            "retry_active": cached.backoff().is_some(),
        })
    });
    let failure = state.failures.get(key).map(|failed| {
        let peer = match failed.reason {
            Failure::PeerServFail(peer) => Some(peer.to_string()),
            _ => None,
        };
        let remaining = failed.expires_at.saturating_duration_since(Instant::now());
        serde_json::json!({
            "servfail_peer": peer,
            "remaining_ms": remaining.as_millis() as u64,
            "configured_secs": limits.failure_secs,
        })
    });
    serde_json::json!({
        "pid": std::process::id(),
        "question": key.query.name().to_ascii(),
        "need_signatures": key.need_signatures,
        "entries": state.cache.len(),
        "bytes": state.bytes,
        "order": state.order.len(),
        // Inspect FIFO membership independently so an orphaned key stays visible.
        "ordered_key": state.order.values().any(|(ordered, _)| ordered == key),
        "scopes": state.scoped.len(),
        "failures": state.failures.len(),
        "failure_order": state.failure_order.len(),
        "ordered_failure_key": state.failure_order.contains(key),
        "flights": state.flights.len(),
        "entry": entry,
        "failure": failure,
    })
}
