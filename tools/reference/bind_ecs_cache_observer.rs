// Disposable S05-ECS-001 overlay. Follow the returned answer to its cache
// entry so shared client ECS cannot hide a selection from another route.
impl Pool {
    pub async fn lookup_with_address(
        &self,
        key: Key,
        address: Option<std::net::IpAddr>,
        ingress_deadline: Instant,
    ) -> Result<Hit, Failure> {
        let result = self
            .lookup_before_observation(key.clone(), address, ingress_deadline)
            .await;
        if key.query.name().to_ascii() == "www.example.test." {
            let state = self.state.lock().unwrap();
            let selected = result.as_ref().ok().and_then(|hit| {
                state.scoped.values().flatten().find_map(|scope| {
                    let entry = state.cache.get(&scope.value)?;
                    if !Arc::ptr_eq(&entry.answer, &hit.answer) {
                        return None;
                    }
                    let reported_scope = match entry.answer.ecs_scope {
                        Some(UpstreamEcsScope::Reported(prefix)) => Some(prefix),
                        _ => None,
                    };
                    Some(serde_json::json!({
                        "route": scope.value.route,
                        "network": scope.network.to_string(),
                        "covering": scope.use_as == ScopeUse::Covering,
                        "scope": reported_scope,
                        "ttl": entry.answer.ttl,
                        "diagnostic": entry.answer.diagnostic.is_some(),
                        "fresh": entry.fresh(),
                        "stale_allowed": entry.answer.stale_allowed,
                        "retry_set": entry.retry.is_some(),
                        "cached_hit": hit.cached,
                    }))
                })
            });
            let row = serde_json::json!({
                "pid": std::process::id(),
                "client": address,
                "route": key.route,
                "selected": selected,
                "entries": state.cache.len(),
                "failures": state.failures.len(),
                "flights": state.flights.len(),
            });
            drop(state);
            eprintln!("synthetic-bind-ecs-cache {row}");
        }
        result
    }
}
