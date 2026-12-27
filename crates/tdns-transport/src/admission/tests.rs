use super::*;

fn budget() -> ClientAdmission {
    ClientAdmission::new(ClientAdmissionLimits {
        connections: ResourceLimits::new(4, 2).unwrap(),
        streams: ResourceLimits::new(4, 2).unwrap(),
        resolver_waiters: ResourceLimits::new(4, 1).unwrap(),
    })
}
fn peer(last: u8) -> SocketAddr {
    ([127, 0, 0, last], 40000).into()
}

#[test]
fn s03_client_fairness_001_independent_limits_reclaim_all_client_ownership() {
    let budget = budget();
    let one = budget.connection(peer(1)).unwrap();
    let scope = one.scope();
    let second = budget.connection(peer(1)).unwrap();
    assert_eq!(
        budget.connection(peer(1)).err().unwrap(),
        AdmissionRejection {
            resource: AdmissionResource::Connection,
            limit: AdmissionLimit::Client
        }
    );
    let stream = scope.request().unwrap();
    let other_stream = second.scope().request().unwrap();
    assert_eq!(
        scope.request().err().unwrap(),
        AdmissionRejection {
            resource: AdmissionResource::Stream,
            limit: AdmissionLimit::Client
        }
    );
    let other = budget.connection(peer(2)).unwrap();
    let other_request = other.scope().request().unwrap();
    let last = budget.connection(peer(3)).unwrap();
    let last_request = last.scope().request().unwrap();
    assert_eq!(
        budget.connection(peer(4)).err().unwrap().limit,
        AdmissionLimit::Global
    );
    assert_eq!(
        last.scope().request().err().unwrap().limit,
        AdmissionLimit::Global
    );
    let snapshot = budget.snapshot();
    assert_eq!(
        snapshot.connections,
        AdmissionTotals {
            active: 4,
            admitted: 4,
            rejected_global: 1,
            rejected_client: 1
        }
    );
    assert_eq!(
        snapshot.streams,
        AdmissionTotals {
            active: 4,
            admitted: 4,
            rejected_global: 1,
            rejected_client: 1
        }
    );
    assert_eq!(snapshot.registered_clients, 3);
    drop((one, second, other, last));
    assert_eq!(budget.snapshot().connections.active, 0);
    assert_eq!(budget.snapshot().registered_clients, 3);
    drop((stream, other_stream, other_request, last_request));
    assert_eq!(budget.snapshot().registered_clients, 0);
    for id in 1..=128 {
        drop(budget.connection(peer(id)).unwrap());
    }
    assert_eq!(budget.snapshot().registered_clients, 0);
}

#[test]
fn s03_client_fairness_001_mapped_peers_share_limits_and_link_scopes_remain_distinct() {
    let budget = budget();
    let one = budget.connection(peer(1)).unwrap();
    let mapped = budget
        .connection("[::ffff:127.0.0.1]:50000".parse().unwrap())
        .unwrap();
    assert_eq!(
        budget.connection(peer(1)).err().unwrap().limit,
        AdmissionLimit::Client
    );
    drop((one, mapped));
    let one = budget
        .connection("[fe80::1%1]:40000".parse().unwrap())
        .unwrap();
    let two = budget
        .connection("[fe80::1%2]:40000".parse().unwrap())
        .unwrap();
    assert_eq!(budget.snapshot().registered_clients, 2);
    drop((one, two));
    assert_eq!(budget.snapshot().registered_clients, 0);
}

#[tokio::test]
async fn s03_client_fairness_001_waiters_are_separate_and_spawned_workers_have_no_client_scope() {
    assert!(acquire_client_waiter().unwrap().is_none());
    let budget = budget();
    let connection = budget.connection(peer(1)).unwrap();
    let stream = connection.scope().request().unwrap();
    stream
        .run(async {
            let waiter = acquire_client_waiter().unwrap().unwrap();
            assert_eq!(
                acquire_client_waiter().err().unwrap(),
                AdmissionRejection {
                    resource: AdmissionResource::ResolverWaiter,
                    limit: AdmissionLimit::Client
                }
            );
            assert_eq!(budget.snapshot().resolver_waiters.active, 1);
            tokio::spawn(async {
                assert!(acquire_client_waiter().unwrap().is_none());
            })
            .await
            .unwrap();
            drop(waiter);
            assert_eq!(budget.snapshot().resolver_waiters.active, 0);
        })
        .await;
    assert!(acquire_client_waiter().unwrap().is_none());
    assert_eq!(budget.snapshot().streams.active, 0);
    drop(connection);
    assert_eq!(budget.snapshot().registered_clients, 0);
}

#[tokio::test]
async fn s03_client_fairness_001_cancelled_request_returns_waiter_and_stream_tickets() {
    let budget = budget();
    let connection = budget.connection(peer(1)).unwrap();
    let stream = connection.scope().request().unwrap();
    let (seen, ready) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(stream.run(async move {
        let _waiter = acquire_client_waiter().unwrap().unwrap();
        seen.send(()).unwrap();
        std::future::pending::<()>().await;
    }));
    ready.await.unwrap();
    assert_eq!(budget.snapshot().streams.active, 1);
    assert_eq!(budget.snapshot().resolver_waiters.active, 1);
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    let snapshot = budget.snapshot();
    assert_eq!(snapshot.connections.active, 1);
    assert_eq!(snapshot.streams.active, 0);
    assert_eq!(snapshot.resolver_waiters.active, 0);
    drop(connection);
    assert_eq!(budget.snapshot().registered_clients, 0);
}

#[test]
fn s03_client_fairness_001_limits_reject_unbounded_or_empty_admission() {
    for (total, client) in [(0, 1), (16385, 1), (4, 0), (4, 5)] {
        assert!(ResourceLimits::new(total, client).is_err());
    }
    assert_eq!(ResourceLimits::new(1, 1).unwrap().total(), 1);
    assert_eq!(
        ResourceLimits::new(16384, 16384).unwrap().per_client(),
        16384
    );
}

#[tokio::test]
async fn s03_client_fairness_001_global_waiter_pressure_preserves_an_independent_request_budget() {
    let mut limits = budget().limits();
    limits.resolver_waiters = ResourceLimits::new(1, 1).unwrap();
    let owner = ClientAdmission::new(limits);
    let one = owner.connection(peer(1)).unwrap();
    let two = owner.connection(peer(2)).unwrap();
    one.scope()
        .request()
        .unwrap()
        .run(async {
            let first = acquire_client_waiter().unwrap().unwrap();
            two.scope()
                .request()
                .unwrap()
                .run(async {
                    assert_eq!(
                        acquire_client_waiter().err().unwrap(),
                        AdmissionRejection {
                            resource: AdmissionResource::ResolverWaiter,
                            limit: AdmissionLimit::Global
                        }
                    );
                })
                .await;
            assert_eq!(owner.snapshot().streams.active, 1);
            assert_eq!(owner.snapshot().resolver_waiters.rejected_global, 1);
            drop(first);
        })
        .await;
    two.scope()
        .request()
        .unwrap()
        .run(async {
            drop(acquire_client_waiter().unwrap().unwrap());
        })
        .await;
    drop((one, two));
    assert_eq!(owner.snapshot().registered_clients, 0);
}

#[test]
fn s03_client_fairness_001_snapshot_is_bounded_private_and_counters_saturate() {
    let owner = budget();
    owner.inner.state.lock().unwrap().totals[0].admitted = u64::MAX;
    let one = owner.connection(peer(1)).unwrap();
    let two = owner.connection(peer(1)).unwrap();
    owner.inner.state.lock().unwrap().totals[0].rejected_client = u64::MAX;
    assert!(owner.connection(peer(1)).is_err());
    let snapshot = owner.snapshot();
    assert_eq!(snapshot.connections.admitted, u64::MAX);
    assert_eq!(snapshot.connections.rejected_client, u64::MAX);
    let mut wire = Vec::new();
    snapshot.write(&mut wire).unwrap();
    let wire = String::from_utf8(wire).unwrap();
    let lines: Vec<_> = wire.lines().collect();
    assert_eq!(lines.len(), 4);
    assert_eq!(lines[0], "client_admission version=1 registered_clients=1");
    assert!(!wire.contains("127.0.0.1"));
    assert_eq!(owner.snapshot(), snapshot);
    drop((one, two));
    assert_eq!(owner.snapshot().registered_clients, 0);
}

#[test]
fn s01_resource_001_busy_client_ownership_is_unavailable_without_blocking() {
    let owner = budget();
    let connection = owner.connection(peer(1)).unwrap();
    let state = owner.inner.state.lock().unwrap();
    assert!(owner.try_snapshot().is_none());
    drop(state);
    let snapshot = owner.try_snapshot().unwrap();
    assert_eq!(snapshot.connections.active, 1);
    assert_eq!(snapshot.registered_clients, 1);
    drop(connection);
    assert_eq!(owner.try_snapshot().unwrap().registered_clients, 0);
}

#[test]
fn s01_resource_001_poisoned_client_ownership_is_unavailable_to_nonblocking_samples() {
    let owner = budget();
    let poisoned = owner.clone();
    let panic = std::thread::spawn(move || {
        let _state = poisoned.inner.state.lock().unwrap();
        panic!("poison admission registry for report regression");
    })
    .join();
    assert!(panic.is_err());
    assert!(owner.try_snapshot().is_none());

    // The established SIGUSR2 snapshot contract continues to recover the
    // poisoned mutex and return its counters.
    assert_eq!(owner.snapshot().registered_clients, 0);
}
