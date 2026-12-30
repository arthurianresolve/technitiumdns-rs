use super::exclusive::Reservation;
use super::*;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;
use tokio::time::{advance, timeout};

struct Socket(Arc<AtomicUsize>);
impl Drop for Socket {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

fn settings(idle: u64, age: u64) -> ConnectionPoolSettings {
    ConnectionPoolSettings::new(
        1,
        1,
        Duration::from_millis(idle),
        Duration::from_millis(age),
    )
    .unwrap()
}
fn key(scope: u8, peer: u8) -> PoolKey<u8> {
    PoolKey {
        scope,
        sources: OutboundSources::default(),
        peer: ([127, 0, 0, peer], 853).into(),
        name: "localhost".into(),
        trust: [1; 32],
        uri: None,
    }
}
async fn fresh(
    pool: &Arc<ExclusivePool<u8, Socket>>,
    scope: u8,
    peer: u8,
    settings: ConnectionPoolSettings,
) -> Reservation<u8> {
    let Checkout::Connect(reservation) = pool
        .checkout(
            key(scope, peer),
            settings,
            Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap()
    else {
        panic!("expected a fresh isolated connection")
    };
    reservation
}

#[tokio::test(start_paused = true)]
async fn s03_pool_lifecycle_001_idle_expiry_releases_capacity_without_another_query() {
    let budget = Arc::new(ConnectionBudget::default());
    let pool = ExclusivePool::new(Transport::Dot, budget.clone());
    let dropped = Arc::new(AtomicUsize::new(0));
    let options = settings(10, 40);
    pool.recycle(
        fresh(&pool, 0, 1, options)
            .await
            .connected(Socket(dropped.clone())),
    );
    tokio::task::yield_now().await;
    advance(Duration::from_millis(9)).await;
    assert_eq!(dropped.load(Ordering::Relaxed), 0);
    advance(Duration::from_millis(1)).await;
    tokio::task::yield_now().await;
    assert_eq!(dropped.load(Ordering::Relaxed), 1);
    assert_eq!(pool.idle_count(), 0);
    assert_eq!(
        budget
            .upstream(Transport::Dot, key(0, 1).peer, options)
            .unwrap()
            .reserved(),
        0
    );
}

#[tokio::test(start_paused = true)]
async fn s03_pool_lifecycle_001_reuse_updates_idle_time_without_extending_maximum_age() {
    let pool = ExclusivePool::new(Transport::Dot, Arc::default());
    let dropped = Arc::new(AtomicUsize::new(0));
    let options = settings(10, 40);
    pool.recycle(
        fresh(&pool, 0, 1, options)
            .await
            .connected(Socket(dropped.clone())),
    );
    for _ in 0..4 {
        advance(Duration::from_millis(9)).await;
        let Checkout::Cached(entry) = pool
            .checkout(key(0, 1), options, Instant::now() + Duration::from_secs(1))
            .await
            .unwrap()
        else {
            panic!("a live correlated connection should be reusable")
        };
        pool.recycle(entry);
        assert_eq!(dropped.load(Ordering::Relaxed), 0);
    }
    advance(Duration::from_millis(4)).await;
    tokio::task::yield_now().await;
    assert_eq!(dropped.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn s03_pool_lifecycle_001_an_idle_other_view_is_retired_at_capacity() {
    let pool = ExclusivePool::new(Transport::Dot, Arc::default());
    let dropped = Arc::new(AtomicUsize::new(0));
    let options = settings(10000, 60000);
    pool.recycle(
        fresh(&pool, 0, 1, options)
            .await
            .connected(Socket(dropped.clone())),
    );
    let other = fresh(&pool, 1, 1, options).await;
    assert_eq!(dropped.load(Ordering::Relaxed), 1);
    assert_eq!(pool.idle_count(), 0);
    drop(other);
}

#[tokio::test]
async fn s03_pool_lifecycle_001_global_pressure_retires_idle_in_another_transport_pool() {
    let budget = Arc::new(ConnectionBudget::default());
    let capacity =
        ConnectionPoolSettings::new(256, 0, Duration::from_secs(10), Duration::from_secs(60))
            .unwrap();
    let busy = budget
        .upstream(Transport::Doq, key(0, 3).peer, capacity)
        .unwrap();
    let mut holds = Vec::new();
    for _ in 1..MAX_CONNECTIONS {
        holds.push(
            busy.acquire(Instant::now() + Duration::from_secs(1))
                .await
                .unwrap(),
        );
    }
    let dot = ExclusivePool::new(Transport::Dot, budget.clone());
    let doh = ExclusivePool::new(Transport::Doh2, budget.clone());
    let dropped = Arc::new(AtomicUsize::new(0));
    let options = settings(10000, 60000);
    dot.recycle(
        fresh(&dot, 0, 1, options)
            .await
            .connected(Socket(dropped.clone())),
    );
    tokio::task::yield_now().await;
    let other = timeout(Duration::from_secs(1), fresh(&doh, 0, 2, options))
        .await
        .unwrap();
    assert_eq!(dropped.load(Ordering::Relaxed), 1);
    assert_eq!(budget.claimed.load(Ordering::Relaxed), MAX_CONNECTIONS);
    drop((other, holds));
    assert_eq!(budget.claimed.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn s03_pool_lifecycle_001_cancellation_returns_a_partial_capacity_reservation() {
    let budget = ConnectionBudget {
        total: Arc::new(Semaphore::new(1)),
        ..ConnectionBudget::default()
    };
    let options = settings(10000, 60000);
    let first = budget
        .upstream(Transport::Dot, key(0, 1).peer, options)
        .unwrap();
    let second = budget
        .upstream(Transport::Dot, key(0, 2).peer, options)
        .unwrap();
    let hold = first
        .acquire(Instant::now() + Duration::from_secs(1))
        .await
        .unwrap();
    let mut waiting = Box::pin(second.acquire(Instant::now() + Duration::from_secs(1)));
    tokio::select! { biased; _ = &mut waiting => panic!("aggregate capacity was full"), _=tokio::task::yield_now()=>{} }
    assert_eq!(second.reserved(), 1);
    drop(waiting);
    assert_eq!(second.reserved(), 0);
    drop(hold);
    drop(
        second
            .acquire(Instant::now() + Duration::from_secs(1))
            .await
            .unwrap(),
    );
    assert_eq!(second.reserved(), 0);
    assert!(second.acquire(Instant::now()).await.is_err());
    assert_eq!(second.reserved(), 0);
}

#[tokio::test]
async fn s01_resource_001_endpoint_exhaustion_is_visible_with_aggregate_headroom() {
    let budget = ConnectionBudget::default();
    let upstream = budget
        .upstream(
            Transport::Dot,
            "127.0.0.1:853".parse().unwrap(),
            settings(10_000, 60_000),
        )
        .unwrap();
    let held = upstream
        .acquire(Instant::now() + Duration::from_secs(1))
        .await
        .unwrap();
    let mut waiting = Box::pin(upstream.acquire(Instant::now() + Duration::from_secs(1)));
    let mut cx = Context::from_waker(std::task::Waker::noop());
    assert!(waiting.as_mut().poll(&mut cx).is_pending());

    let snapshot = budget.snapshot();
    assert_eq!(snapshot.connection_limit, 256);
    assert_eq!(
        (snapshot.reserved, snapshot.claimed, snapshot.global_waiters),
        (1, 1, 0)
    );
    let endpoints = snapshot.upstreams.unwrap();
    assert_eq!(endpoints.connection_limit, 1);
    assert_eq!(
        (endpoints.reserved, endpoints.claimed, endpoints.waiters),
        (1, 1, 1)
    );
    drop(waiting);
    assert_eq!(budget.snapshot().upstreams.unwrap().waiters, 0);
    drop(held);
    assert!(budget.snapshot().quiescent());
}

#[tokio::test]
async fn s03_pool_lifecycle_001_disabling_idle_reuse_and_dropping_pool_close_sockets() {
    let dropped = Arc::new(AtomicUsize::new(0));
    let options =
        ConnectionPoolSettings::new(1, 0, Duration::from_secs(10), Duration::from_secs(60))
            .unwrap();
    let pool = ExclusivePool::new(Transport::Dot, Arc::default());
    pool.recycle(
        fresh(&pool, 0, 1, options)
            .await
            .connected(Socket(dropped.clone())),
    );
    assert_eq!(dropped.load(Ordering::Relaxed), 1);
    assert_eq!(pool.idle_count(), 0);
    let pool = ExclusivePool::new(Transport::Dot, Arc::default());
    pool.recycle(
        fresh(&pool, 0, 1, settings(10000, 60000))
            .await
            .connected(Socket(dropped.clone())),
    );
    tokio::task::yield_now().await;
    drop(pool);
    assert_eq!(dropped.load(Ordering::Relaxed), 2);
}

#[test]
fn s03_pool_lifecycle_001_candidate_settings_do_not_change_the_serving_registry() {
    let budget = ConnectionBudget::default();
    let peer = key(0, 1).peer;
    let alias = "[::ffff:127.0.0.1]:853".parse().unwrap();
    let current = settings(10000, 60000);
    let next = settings(5000, 60000);
    budget
        .check_upstream_settings(Transport::Dot, peer, next)
        .unwrap();
    assert_eq!(budget.snapshot().upstreams.unwrap().registered, 0);
    let serving = budget.upstream(Transport::Dot, peer, current).unwrap();
    budget
        .check_upstream_settings(Transport::Dot, alias, current)
        .unwrap();
    assert_eq!(
        budget
            .check_upstream_settings(Transport::Dot, alias, next)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    budget
        .check_upstream_settings(Transport::Doq, alias, next)
        .unwrap();
    assert_eq!(budget.snapshot().upstreams.unwrap().registered, 1);
    assert!(Arc::ptr_eq(
        &serving,
        &budget.upstream(Transport::Dot, peer, current).unwrap()
    ));
}

#[test]
fn s03_pool_lifecycle_001_conflicting_alias_settings_and_unbounded_registrations_are_rejected() {
    let budget = ConnectionBudget::default();
    let options = settings(10000, 60000);
    let first = budget
        .upstream(Transport::Dot, key(0, 1).peer, options)
        .unwrap();
    let alternative =
        ConnectionPoolSettings::new(2, 1, options.idle_timeout(), options.max_age()).unwrap();
    assert_eq!(
        budget
            .upstream(Transport::Dot, key(0, 1).peer, alternative)
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    let mut entries = vec![first];
    for port in 1..MAX_UPSTREAMS {
        entries.push(
            budget
                .upstream(
                    Transport::Dot,
                    ([127, 0, 0, 1], port as u16).into(),
                    options,
                )
                .unwrap(),
        );
    }
    assert_eq!(
        budget
            .upstream(Transport::Dot, key(0, 2).peer, options)
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    entries.pop();
    assert!(
        budget
            .upstream(Transport::Dot, key(0, 2).peer, options)
            .is_ok()
    );
}

struct Driver {
    upstream: Arc<UpstreamBudget>,
    closed: Arc<AtomicUsize>,
}
impl Future for Driver {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
        Poll::Pending
    }
}
impl Drop for Driver {
    fn drop(&mut self) {
        assert_eq!(
            self.upstream.reserved(),
            1,
            "capacity released before the socket driver"
        );
        self.closed.fetch_add(1, Ordering::Relaxed);
    }
}

#[tokio::test]
async fn s03_pool_lifecycle_001_background_driver_keeps_capacity_until_teardown() {
    let budget = ConnectionBudget::default();
    let settings =
        ConnectionPoolSettings::new(1, 0, Duration::from_secs(10), Duration::from_secs(60))
            .unwrap();
    let upstream = budget
        .upstream(Transport::Doh2, "127.0.0.1:443".parse().unwrap(), settings)
        .unwrap();
    let closed = Arc::new(AtomicUsize::new(0));
    for poll_first in [false, true] {
        let permit = upstream
            .acquire(Instant::now() + Duration::from_secs(1))
            .await
            .unwrap();
        let driver = Driver {
            upstream: upstream.clone(),
            closed: closed.clone(),
        };
        if poll_first {
            let task = tokio::spawn(permit.hold_while(driver));
            tokio::task::yield_now().await;
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        } else {
            drop(permit.hold_while(driver));
        }
        assert_eq!(upstream.reserved(), 0);
    }
    assert_eq!(closed.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn s03_pool_lifecycle_001_aggregate_idle_retention_remains_bounded() {
    let pool = ExclusivePool::new(Transport::Dot, Arc::default());
    let dropped = Arc::new(AtomicUsize::new(0));
    for peer in 1..=17 {
        let reservation = fresh(&pool, 0, peer, ConnectionPoolSettings::default()).await;
        pool.recycle(reservation.connected(Socket(dropped.clone())));
    }
    assert_eq!(pool.idle_count(), 16);
    assert_eq!(dropped.load(Ordering::Relaxed), 1);
    let larger =
        ConnectionPoolSettings::new(64, 64, Duration::from_secs(10), Duration::from_secs(60))
            .unwrap();
    for scope in 0..64 {
        let reservation = fresh(&pool, scope, 100, larger).await;
        pool.recycle(reservation.connected(Socket(dropped.clone())));
    }
    assert_eq!(pool.idle_count(), 64);
    assert_eq!(dropped.load(Ordering::Relaxed), 17);
}

#[tokio::test]
async fn s03_pool_lifecycle_001_draining_capacity_does_not_trigger_extra_idle_eviction() {
    let budget = ConnectionBudget::default();
    let settings =
        ConnectionPoolSettings::new(1, 1, Duration::from_secs(10), Duration::from_secs(60))
            .unwrap();
    let upstream = budget
        .upstream(Transport::Doq, "127.0.0.1:853".parse().unwrap(), settings)
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(1);
    let permit = upstream.acquire(deadline).await.unwrap();
    let waiting = Waiting::new(&upstream.waiting, &upstream.pressure);
    assert!(upstream.pressured());
    let draining = permit.retiring();
    assert!(!upstream.pressured());
    assert_eq!(upstream.reserved(), 1);
    drop(draining);
    assert_eq!(upstream.reserved(), 0);
    assert!(!upstream.pressured());
    drop(waiting);
    // Quinn/Semaphore may have assigned a released seat to a waiter before
    // its future resumes. That assigned-but-unpromoted seat is not pressure.
    let assigned = upstream.slots.clone().acquire_owned().await.unwrap();
    let waiting = Waiting::new(&upstream.waiting, &upstream.pressure);
    assert_eq!(upstream.reserved(), 1);
    assert!(!upstream.pressured());
    drop((assigned, waiting));
    assert_eq!(upstream.reserved(), 0);
    assert_eq!(upstream.claimed.load(Ordering::Relaxed), 0);
    assert_eq!(budget.claimed.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn s01_resource_001_snapshot_distinguishes_peer_and_global_waiters() {
    let budget = ConnectionBudget::default();
    let options =
        ConnectionPoolSettings::new(256, 0, Duration::from_secs(10), Duration::from_secs(60))
            .unwrap();
    let first = budget
        .upstream(Transport::Dot, "127.0.0.1:853".parse().unwrap(), options)
        .unwrap();
    let second = budget
        .upstream(Transport::Doh2, "127.0.0.1:443".parse().unwrap(), options)
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut held = Vec::new();
    for _ in 0..256 {
        held.push(first.acquire(deadline).await.unwrap());
    }
    // Reach the capacity wait, rather than a cooperative scheduling yield.
    let mut peer_waiter = Box::pin(tokio::task::unconstrained(first.acquire(deadline)));
    let mut global_waiter = Box::pin(tokio::task::unconstrained(second.acquire(deadline)));
    let mut cx = Context::from_waker(std::task::Waker::noop());
    assert!(peer_waiter.as_mut().poll(&mut cx).is_pending());
    assert!(global_waiter.as_mut().poll(&mut cx).is_pending());
    let full = budget.snapshot();
    assert_eq!(full.connection_limit, 256);
    assert_eq!(
        (full.reserved, full.claimed, full.global_waiters),
        (256, 256, 1)
    );
    let endpoints = full.upstreams.unwrap();
    assert_eq!(endpoints.registered, 2);
    assert_eq!(endpoints.connection_limit, 512);
    assert_eq!(
        (endpoints.reserved, endpoints.claimed, endpoints.waiters),
        (257, 257, 1)
    );
    assert!(!full.quiescent());
    drop((peer_waiter, global_waiter));
    let cancelled = budget.snapshot();
    assert_eq!(cancelled.global_waiters, 0);
    assert_eq!(cancelled.upstreams.unwrap().waiters, 0);
    assert_eq!(cancelled.upstreams.unwrap().reserved, 256);
    drop(held);
    assert!(budget.snapshot().quiescent());
}

#[tokio::test]
async fn s01_resource_001_cloned_permit_and_drain_are_counted_once_until_release() {
    let budget = ConnectionBudget::default();
    let options = settings(10, 40);
    let first = budget
        .upstream(Transport::Doq, "127.0.0.1:853".parse().unwrap(), options)
        .unwrap();
    let alias = budget
        .upstream(
            Transport::Doq,
            "[::ffff:127.0.0.1]:853".parse().unwrap(),
            options,
        )
        .unwrap();
    assert!(Arc::ptr_eq(&first, &alias));
    let permit = first
        .acquire(Instant::now() + Duration::from_secs(1))
        .await
        .unwrap();
    let copy = permit.clone();
    drop(permit);
    assert_eq!(budget.snapshot().reserved, 1);
    assert_eq!(budget.snapshot().upstreams.unwrap().registered, 1);
    let draining = copy.retiring().hold_while(std::future::pending::<()>());
    let snapshot = budget.snapshot();
    assert_eq!(
        (snapshot.reserved, snapshot.claimed, snapshot.retiring),
        (1, 1, 1)
    );
    assert_eq!(snapshot.upstreams.unwrap().retiring, 1);
    assert!(!snapshot.quiescent());
    drop(draining);
    assert!(budget.snapshot().quiescent());
}

#[test]
fn s01_resource_001_busy_or_poisoned_registry_is_unavailable_without_mutation() {
    let budget = ConnectionBudget::default();
    let upstream = budget
        .upstream(Transport::Dot, key(0, 1).peer, settings(10, 40))
        .unwrap();
    let locked = budget.upstreams.lock().unwrap();
    let snapshot = budget.snapshot();
    assert_eq!(snapshot.upstreams, None);
    assert_eq!(snapshot.reserved, 0);
    assert!(!snapshot.quiescent());
    drop(locked);
    let empty = budget.snapshot();
    assert!(empty.quiescent());
    assert_eq!(empty.upstream_limit, 256);
    assert_eq!(empty.upstreams.unwrap().registered, 1);
    drop(upstream);
    assert_eq!(budget.snapshot(), empty);
    let poisoned = std::panic::catch_unwind(|| {
        let _locked = budget.upstreams.lock().unwrap();
        panic!("synthetic registry poison");
    });
    assert!(poisoned.is_err());
    assert_eq!(budget.snapshot().upstreams, None);
    assert!(!budget.snapshot().quiescent());
}

#[tokio::test(start_paused = true)]
async fn s01_resource_001_idle_pool_ownership_releases_without_monitor_retention() {
    let budget = Arc::new(ConnectionBudget::default());
    let pool = ExclusivePool::new(Transport::Dot, budget.clone());
    let dropped = Arc::new(AtomicUsize::new(0));
    pool.recycle(
        fresh(&pool, 0, 1, settings(10, 40))
            .await
            .connected(Socket(dropped.clone())),
    );
    assert_eq!(pool.idle_count(), 1);
    let idle = budget.snapshot();
    assert_eq!((idle.reserved, idle.claimed), (1, 1));
    assert!(!idle.quiescent());
    assert_eq!(pool.idle_count(), 1);
    drop(pool);
    assert_eq!(dropped.load(Ordering::Relaxed), 1);
    assert!(budget.snapshot().quiescent());
}
