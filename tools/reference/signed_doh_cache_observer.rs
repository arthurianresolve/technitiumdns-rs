// Disposable S05-ECS-001 overlay. Match the returned Arc to its stored scope
// after each client lookup, including warm reads that publish no new answer.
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
        if key.query.name().to_ascii() == "lab.example.com." {
            let state = self.state.lock().unwrap();
            let selected = state.scoped.values().flatten().find_map(|scope| {
                let entry = state.cache.get(&scope.value)?;
                let hit = result.as_ref().ok()?;
                if !Arc::ptr_eq(&entry.answer, &hit.answer) {
                    return None;
                }
                let answer = &entry.answer;
                let proof: Vec<_> = answer
                    .message
                    .answers
                    .iter()
                    .map(|rr| (u16::from(rr.record_type()), format!("{:?}", rr.proof)))
                    .collect();
                Some(serde_json::json!({
                    "network": scope.network.to_string(), "unchecked": scope.value.unchecked,
                    "scope": match answer.ecs_scope {
                        Some(UpstreamEcsScope::Reported(prefix)) => Some(prefix),
                        _ => None,
                    },
                    "covering": scope.use_as == ScopeUse::Covering, "proof": proof,
                    "diagnostic": answer.diagnostic.is_some(), "ttl": answer.ttl,
                    "fresh": entry.fresh(), "retry_set": entry.retry.is_some(),
                    "stale_allowed": answer.stale_allowed, "cached_hit": hit.cached,
                }))
            });
            let row = serde_json::json!({
                "pid": std::process::id(), "client": address, "selected": selected,
                "entries": state.cache.len(), "failures": state.failures.len(),
                "flights": state.flights.len(),
            });
            drop(state);
            eprintln!("synthetic-signed-doh-cache {row}");
        }
        result
    }
}
