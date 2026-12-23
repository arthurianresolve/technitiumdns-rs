// Development-only daemon observer. The copied pool owns this guard and handle.
struct DeadlineWaiter<'a> {
    receiver: Option<Receiver>,
    permit: Option<tokio::sync::SemaphorePermit<'a>>,
    pool: &'a Pool,
    key: Key,
    client: Option<std::net::IpAddr>,
}

impl<'a> DeadlineWaiter<'a> {
    fn new(
        pool: &'a Pool,
        key: Key,
        client: Option<std::net::IpAddr>,
        receiver: Receiver,
        permit: tokio::sync::SemaphorePermit<'a>,
    ) -> Self {
        let value = Self {
            receiver: Some(receiver),
            permit: Some(permit),
            pool,
            key,
            client,
        };
        let state = pool.state.lock().unwrap();
        emit_deadline_state(pool, &state, &value.key, client, "attach", None);
        value
    }
}

impl std::ops::Deref for DeadlineWaiter<'_> {
    type Target = Receiver;
    fn deref(&self) -> &Receiver {
        self.receiver.as_ref().unwrap()
    }
}

impl std::ops::DerefMut for DeadlineWaiter<'_> {
    fn deref_mut(&mut self) -> &mut Receiver {
        self.receiver.as_mut().unwrap()
    }
}

impl Drop for DeadlineWaiter<'_> {
    fn drop(&mut self) {
        drop(self.receiver.take());
        drop(self.permit.take());
        let state = self.pool.state.lock().unwrap();
        emit_deadline_state(self.pool, &state, &self.key, self.client, "detach", None);
    }
}

fn emit_deadline_state(
    pool: &Pool,
    state: &State,
    key: &Key,
    client: Option<std::net::IpAddr>,
    phase: &str,
    hit: Option<&Hit>,
) {
    if key.query.name().to_ascii() != "held.waiter.example." {
        return;
    }
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    let flight = state.flights.get(key);
    let charges = state
        .cache
        .values()
        .map(|entry| entry.charge)
        .collect::<Vec<_>>();
    let selected = hit.map(|hit| {
        state
            .cache
            .values()
            .filter(|entry| Arc::ptr_eq(&entry.answer, &hit.answer))
            .count()
    });
    eprintln!(
        "synthetic-deadline-state {}",
        serde_json::json!({
            "pid": std::process::id(), "phase": phase, "client": client.map(|ip| ip.to_string()),
            "since_first_ms": START.get_or_init(std::time::Instant::now).elapsed().as_millis(),
            "name": key.query.name().to_ascii(), "route": key.route, "generation": key.generation,
            "waiters": pool.limits.waiters - pool.waiters.available_permits(),
            "workers": pool.limits.workers - pool.workers.available_permits(),
            "flights": state.flights.len(), "receivers": flight.map(|f| f.deadline_sender.receiver_count()),
            "task_finished": flight.map(|f| f.task.is_finished()),
            "entries": state.cache.len(), "order": state.order.len(), "bytes": state.bytes,
            "charges": charges, "failures": state.failures.len(),
            "cached": hit.map(|hit| hit.cached), "selected_entries": selected,
            "client_ms": pool.limits.client_ms, "worker_ms": pool.limits.worker_ms,
        })
    );
}
