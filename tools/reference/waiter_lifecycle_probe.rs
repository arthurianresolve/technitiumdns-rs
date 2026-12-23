// Development-only test module appended to the pinned pool test source.
mod lifecycle_campaign {
    use super::*;

    fn snapshot(pool: &Pool, name: &str, phase: &str, caller: Option<usize>) {
        let state = pool.state.lock().unwrap();
        let selected = key(name);
        let flight = state.flights.get(&selected);
        eprintln!(
            "synthetic-waiter-lifecycle {}",
            json!({
                "pid": std::process::id(), "phase": phase, "caller": caller,
                "name": name, "waiters": pool.limits.waiters - pool.waiters.available_permits(),
                "workers": pool.limits.workers - pool.workers.available_permits(),
                "flights": state.flights.len(),
                "receivers": flight.map(|f| f.lifecycle_sender.receiver_count()),
                "task_finished": flight.map(|f| f.task.is_finished()),
                "entries": state.cache.len(), "order": state.order.len(), "bytes": state.bytes,
                "charges": state.cache.values().map(|e| e.charge).collect::<Vec<_>>(),
                "failures": state.failures.len(),
            "limits": {"workers": pool.limits.workers, "queue": pool.limits.queue,
                "waiters": pool.limits.waiters, "client_ms": pool.limits.client_ms,
                "worker_ms": pool.limits.worker_ms},
            })
        );
    }

    async fn attached(pool: &Pool, name: &str, count: usize) {
        wait_for(pool, 1, count).await;
        let state = pool.state.lock().unwrap();
        let flight = &state.flights[&key(name)];
        // The flight retains one receiver; each waiting future retains another.
        assert_eq!(flight.lifecycle_sender.receiver_count(), count + 1);
        assert!(!flight.task.is_finished());
        assert!(state.cache.is_empty());
        assert!(state.order.is_empty());
        assert_eq!(state.bytes, 0);
        assert!(state.failures.is_empty());
    }

    fn caller(
        pool: &Arc<Pool>,
        name: &str,
        deadline: Instant,
    ) -> tokio::task::JoinHandle<Result<Hit, Failure>> {
        let pool = pool.clone();
        let key = key(name);
        tokio::spawn(async move { pool.lookup(key, deadline).await })
    }

    async fn no_peer(socket: &UdpSocket, milliseconds: u64) {
        let mut bytes = [0; 2048];
        assert!(
            timeout(
                Duration::from_millis(milliseconds),
                socket.recv_from(&mut bytes)
            )
            .await
            .is_err()
        );
    }

    async fn capacity(spec: &serde_json::Value, limit: usize) {
        let name = "held.lifecycle.example.";
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pool = test_pool(&socket, 0, limit, spec["worker_ms"].as_u64().unwrap());
        let deadline = Instant::now() + Duration::from_millis(spec["caller_ms"].as_u64().unwrap());
        let mut callers = vec![caller(&pool, name, deadline)];
        let request = held(&socket).await;
        assert_eq!(request.0.queries, [key(name).query]);
        assert_eq!(pool.workers.available_permits(), 0);
        attached(&pool, name, 1).await;
        snapshot(&pool, name, "attach", Some(0));
        for id in 1..limit {
            callers.push(caller(&pool, name, deadline));
            attached(&pool, name, id + 1).await;
            snapshot(&pool, name, "attach", Some(id));
        }
        assert!(matches!(
            caller(&pool, name, deadline).await.unwrap(),
            Err(Failure::Busy)
        ));
        attached(&pool, name, limit).await;
        snapshot(&pool, name, "waiter-rejected", None);

        let last = callers.pop().unwrap();
        last.abort();
        assert!(matches!(last.await, Err(error) if error.is_cancelled()));
        attached(&pool, name, limit - 1).await;
        snapshot(&pool, name, "cancel", Some(limit - 1));
        assert!(matches!(
            caller(&pool, "other.lifecycle.example.", deadline)
                .await
                .unwrap(),
            Err(Failure::Busy)
        ));
        attached(&pool, name, limit - 1).await;
        snapshot(&pool, name, "worker-rejected", None);

        callers.push(caller(&pool, name, deadline));
        attached(&pool, name, limit).await;
        snapshot(&pool, name, "replacement", Some(limit));
        for (index, task) in callers.into_iter().enumerate() {
            task.abort();
            assert!(matches!(task.await, Err(error) if error.is_cancelled()));
            attached(&pool, name, limit - index - 1).await;
            snapshot(&pool, name, "cancel-all", Some(index));
        }
        no_peer(&socket, spec["quiet_ms"].as_u64().unwrap()).await;
        release(&socket, request).await;
        wait_for(&pool, 0, 0).await;
        let hit = caller(&pool, name, Instant::now() + Duration::from_secs(2))
            .await
            .unwrap()
            .unwrap();
        assert!(hit.cached);
        assert!(hit.answer.positive());
        assert_eq!(hit.answer.ttl, 60);
        let state = pool.state.lock().unwrap();
        assert_eq!(state.cache.len(), 1);
        assert_eq!(state.order.len(), 1);
        assert_eq!(state.bytes, state.cache[&key(name)].charge);
        assert!(Arc::ptr_eq(&hit.answer, &state.cache[&key(name)].answer));
        assert!(state.failures.is_empty());
        drop(state);
        snapshot(&pool, name, "warm-after-all-cancelled", None);
        no_peer(&socket, spec["quiet_ms"].as_u64().unwrap()).await;
    }

    async fn deadlines(spec: &serde_json::Value) {
        let name = "deadline.lifecycle.example.";
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pool = test_pool(&socket, 0, 2, spec["worker_ms"].as_u64().unwrap());
        let short = caller(
            &pool,
            name,
            Instant::now() + Duration::from_millis(spec["short_ms"].as_u64().unwrap()),
        );
        let request = held(&socket).await;
        attached(&pool, name, 1).await;
        snapshot(&pool, name, "short-attached", Some(0));
        let long = caller(
            &pool,
            name,
            Instant::now() + Duration::from_millis(spec["long_ms"].as_u64().unwrap()),
        );
        attached(&pool, name, 2).await;
        snapshot(&pool, name, "long-attached", Some(1));
        assert!(matches!(short.await.unwrap(), Err(Failure::Deadline)));
        assert!(!long.is_finished());
        assert_eq!(pool.workers.available_permits(), 0);
        attached(&pool, name, 1).await;
        snapshot(&pool, name, "short-expired", Some(0));
        let replacement = caller(
            &pool,
            name,
            Instant::now() + Duration::from_millis(spec["long_ms"].as_u64().unwrap()),
        );
        attached(&pool, name, 2).await;
        snapshot(&pool, name, "replacement-attached", Some(2));
        no_peer(&socket, spec["quiet_ms"].as_u64().unwrap()).await;
        release(&socket, request).await;
        assert!(!long.await.unwrap().unwrap().cached);
        assert!(!replacement.await.unwrap().unwrap().cached);
        wait_for(&pool, 0, 0).await;
        snapshot(&pool, name, "survivors-completed", None);
        assert!(
            caller(&pool, name, Instant::now() + Duration::from_secs(2))
                .await
                .unwrap()
                .unwrap()
                .cached
        );
        snapshot(&pool, name, "warm-after-deadline", None);
        no_peer(&socket, spec["quiet_ms"].as_u64().unwrap()).await;
    }

    #[tokio::test]
    async fn observe() {
        let spec: serde_json::Value =
            serde_json::from_str(&std::env::var("TDNS_WAITER_INPUTS").unwrap()).unwrap();
        let mode = std::env::var("TDNS_WAITER_MODE").unwrap();
        if mode == "deadlines" {
            deadlines(&spec).await;
        } else {
            let limit = mode.strip_prefix("capacity-").unwrap().parse().unwrap();
            assert!(
                spec["capacity_limits"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|n| n.as_u64() == Some(limit as u64))
            );
            capacity(&spec, limit).await;
        }
    }
}
