// Development-only overlay for the two synthetic Q043 zero-cap questions.
fn observe_zero_cap_cache(
    state: &State,
    request: &Key,
    selected: &Key,
    event: &str,
) -> Option<serde_json::Value> {
    let name = request.query.name().to_ascii();
    if !matches!(
        name.as_str(),
        "ecs-cap-zero-no-client.lab.example.com." | "ecs-cap-zero-explicit.lab.example.com."
    ) {
        return None;
    }
    let base = State::base(selected);
    let scopes = state.scoped.get(&base);
    let scope = scopes.and_then(|scopes| scopes.iter().find(|scope| &scope.value == selected));
    let cached = state.cache.get(selected);
    Some(serde_json::json!({
        "event": event,
        "pid": std::process::id(),
        "name": name,
        "route": selected.route,
        "generation": selected.generation,
        "client_source": request.client_source,
        "outbound_subnet": selected.ecs.map(|network| network.to_string()),
        "scope_count": scopes.map_or(0, Vec::len),
        "storage_scope": scope.map(|scope| scope.network.to_string()),
        "scope_use": scope.map(|scope| format!("{:?}", scope.use_as)),
        "ttl": cached.map(|entry| entry.answer.ttl),
        "fresh": cached.is_some_and(Cached::fresh),
        "retry": cached.is_some_and(|entry| entry.retry.is_some()),
        "cache_entries": state.cache.len(),
        "failures": state.failures.len(),
        "flights": state.flights.len(),
    }))
}
