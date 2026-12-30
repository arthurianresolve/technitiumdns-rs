//! S05-A: held physical peers establish admission, sharing and publication.
use super::*;

fn configured(socket: &UdpSocket, extra: serde_json::Value) -> Arc<Pool> {
    let mut limits = json!({"workers":3,"queue":1,"waiters":8,"worker_ms":4000,
        "foreground_reserved":1,"prefetch_workers":1,"refresh_workers":1});
    limits
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    let config = json!({"views":[{"clients":"127.0.0.1/32","default":{
        "mode":"udp","address":socket.local_addr().unwrap(),"validate":false}}],"limits":limits});
    Arc::new(
        Setup::read(config.to_string().as_bytes())
            .unwrap()
            .service
            .pool,
    )
}
fn begin(pool: &Pool, name: &str, kind: WorkKind) -> Option<Receiver> {
    pool.start(&mut pool.state.lock().unwrap(), &key(name), kind, None)
}
#[tokio::test]
async fn s05_admission_001_002_background_caps_preserve_foreground_and_sharing() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let pool = configured(&socket, json!({}));
    let prefetch = begin(&pool, "prefetch.example.", WorkKind::Prefetch).unwrap();
    let p = held(&socket).await;
    assert!(begin(&pool, "prefetch-full.example.", WorkKind::Prefetch).is_none());
    let refresh = begin(&pool, "refresh.example.", WorkKind::Refresh).unwrap();
    let r = held(&socket).await;
    assert!(begin(&pool, "refresh-full.example.", WorkKind::Refresh).is_none());
    let foreground = ask(&pool, "interactive.example.");
    let f = held(&socket).await;
    assert_eq!(f.0.queries[0], key("interactive.example.").query);
    // Same-key caller shares despite both background classes being full.
    let shared = ask(&pool, "prefetch.example.");
    wait_for(&pool, 3, 2).await;
    release(&socket, f).await;
    assert!(foreground.await.unwrap().is_ok());
    release(&socket, p).await;
    assert!(shared.await.unwrap().is_ok());
    release(&socket, r).await;
    wait_for(&pool, 0, 0).await;
    drop((prefetch, refresh));
    let warm = ask(&pool, "interactive.example.").await.unwrap().unwrap();
    assert!(warm.cached);
    let counts = pool.counters.snapshot();
    assert_eq!(counts.get(Event::ForegroundStarted), 1);
    assert_eq!(counts.get(Event::PrefetchStarted), 1);
    assert_eq!(counts.get(Event::RefreshStarted), 1);
    assert_eq!(counts.get(Event::SharedLookups), 1);
    assert_eq!(counts.get(Event::PrefetchLimit), 1);
    assert_eq!(counts.get(Event::RefreshLimit), 1);
    assert_eq!(counts.get(Event::Requests), 3);
    assert_eq!(counts.get(Event::CacheHits), 1);
    assert_eq!(counts.get(Event::CacheMisses), 2);
    assert_eq!(counts.get(Event::UpstreamExchangeAttempts), 3);
}
#[tokio::test]
async fn s05_admission_002_aggregate_reservation_zero_caps_and_foreground_queue() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let pool = configured(
        &socket,
        json!({"prefetch_workers":3,"refresh_workers":3,"foreground_reserved":2}),
    );
    let _prefetch = begin(&pool, "p.example.", WorkKind::Prefetch).unwrap();
    let p = held(&socket).await;
    assert!(begin(&pool, "r.example.", WorkKind::Refresh).is_none());
    assert_eq!(pool.counters.snapshot().get(Event::BackgroundLimit), 1);
    let first = ask(&pool, "one.example.");
    let f = held(&socket).await;
    let second = ask(&pool, "two.example.");
    let s = held(&socket).await;
    let queued = ask(&pool, "queued.example.");
    wait_for(&pool, 4, 3).await;
    assert!(matches!(
        ask(&pool, "full.example.").await.unwrap(),
        Err(Failure::Busy)
    ));
    release(&socket, f).await;
    first.await.unwrap().unwrap();
    let q = held(&socket).await;
    assert_eq!(q.0.queries[0], key("queued.example.").query);
    for packet in [p, s, q] {
        release(&socket, packet).await;
    }
    second.await.unwrap().unwrap();
    queued.await.unwrap().unwrap();
    wait_for(&pool, 0, 0).await;
    let disabled = configured(&socket, json!({"prefetch_workers":0,"refresh_workers":0}));
    assert!(begin(&disabled, "p.example.", WorkKind::Prefetch).is_none());
    assert!(begin(&disabled, "r.example.", WorkKind::Refresh).is_none());
    assert_eq!(disabled.workers.available_permits(), 3);
}
#[tokio::test]
async fn s05_sharing_001_002_cancelled_refresh_waiter_preserves_worker_and_publication() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let pool = configured(&socket, json!({"stale_secs":120}));
    let k = key("stale.example.");
    let mut answer = scoped_answer(&k, [192, 0, 2, 1], 0, 61);
    Arc::get_mut(&mut answer).unwrap().ecs_scope = None;
    pool.state
        .lock()
        .unwrap()
        .publish(&k, &Ok(answer), pool.limits);
    let caller = ask(&pool, "stale.example.");
    let request = held(&socket).await;
    caller.abort();
    assert!(caller.await.is_err());
    wait_for(&pool, 1, 0).await;
    assert_eq!(pool.refresh.available_permits(), 0);
    release(&socket, request).await;
    wait_for(&pool, 0, 0).await;
    assert!(ask(&pool, "stale.example.").await.unwrap().unwrap().cached);
    assert_eq!(pool.refresh.available_permits(), 1);
    assert_eq!(pool.counters.snapshot().get(Event::RefreshStarted), 1);
}
#[tokio::test]
async fn s05_stale_001_002_reply_ttl_independent_of_retry_and_disabled_refresh() {
    for ttl in [0, 7, 300] {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pool = configured(
            &socket,
            json!({"stale_secs":120,"stale_retry_secs":10,
            "stale_reply_ttl":ttl,"refresh_workers":0}),
        );
        let k = key("ttl.example.");
        let mut a = scoped_answer(&k, [192, 0, 2, 1], 0, 61);
        Arc::get_mut(&mut a).unwrap().ecs_scope = None;
        pool.state.lock().unwrap().publish(&k, &Ok(a), pool.limits);
        let hit = ask(&pool, "ttl.example.").await.unwrap().unwrap();
        assert_eq!(hit.stale_ttl, Some(ttl));
        assert_eq!(pool.counters.snapshot().get(Event::StaleResponses), 1);
        assert_eq!(pool.counters.snapshot().get(Event::RefreshLimit), 1);
        assert_eq!(
            pool.counters
                .snapshot()
                .get(Event::UpstreamExchangeAttempts),
            0
        );
    }
}
#[tokio::test]
async fn s05_observability_001_refresh_failure_counted_once_and_permits_released() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let pool = configured(&socket, json!({"worker_ms":100}));
    let _receiver = begin(&pool, "timeout.example.", WorkKind::Refresh).unwrap();
    let _packet = held(&socket).await;
    wait_for(&pool, 0, 0).await;
    let counts = pool.counters.snapshot();
    assert_eq!(counts.get(Event::RefreshFailures), 1);
    assert_eq!(counts.get(Event::WorkerFailures), 1);
    assert_eq!(pool.workers.available_permits(), 3);
    assert_eq!(pool.background.available_permits(), 2);
    assert_eq!(pool.refresh.available_permits(), 1);
}
#[test]
fn s05_admission_002_invalid_reservations_caps_and_ttls_rejected() {
    for bad in [
        json!({"foreground_reserved":4}),
        json!({"prefetch_workers":4}),
        json!({"refresh_workers":4}),
        json!({"stale_reply_ttl":86401}),
    ] {
        let mut limits = json!({"workers":3});
        limits
            .as_object_mut()
            .unwrap()
            .extend(bad.as_object().unwrap().clone());
        let config = json!({"views":[{"clients":"127.0.0.1/32","default":{
            "mode":"udp","address":"127.0.0.1:5353","validate":false}}],"limits":limits});
        assert!(Setup::read(config.to_string().as_bytes()).is_err());
    }
}
