//! S03-POOL-LIFECYCLE-001: real authenticated peers observe reuse and retirement.
use std::io;
use std::sync::Arc;
use std::time::Duration;

use http::Uri;
use tdns_transport::{
    ConnectionBudget, ConnectionPoolSettings, DohEndpoint, DohPool, DoqEndpoint, DoqPool, DoqTrust,
    DotEndpoint, DotPool, DotStream, OutboundSources, TlsTrust,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{Instant, timeout};

const WINDOW: Duration = Duration::from_secs(3);

#[path = "support/pool_peer.rs"]
mod pool_peer;
use pool_peer::{Event, Peer, Protocol};

fn policy(
    max_connections: usize,
    max_idle: usize,
    idle_ms: u64,
    age_ms: u64,
) -> ConnectionPoolSettings {
    ConnectionPoolSettings::new(
        max_connections,
        max_idle,
        Duration::from_millis(idle_ms),
        Duration::from_millis(age_ms),
    )
    .unwrap()
}
fn deadline() -> Instant {
    Instant::now() + WINDOW
}
fn message(id: u8) -> Vec<u8> {
    let mut bytes = vec![0; 12];
    bytes[0] = id;
    bytes
}
async fn echo(stream: &mut DotStream, id: u8) {
    let input = message(id);
    stream.write_all(&[0, 12]).await.unwrap();
    stream.write_all(&input).await.unwrap();
    stream.flush().await.unwrap();
    let mut output = [0; 14];
    timeout(WINDOW, stream.read_exact(&mut output))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&output[..2], &[0, 12]);
    assert_eq!(&output[2..], input);
}

#[tokio::test]
async fn s03_pool_lifecycle_001_dot_capacity_view_isolation_idle_and_cancelled_wait() {
    let mut peer = Peer::start(Protocol::Dot, 1, false).await;
    let trust = TlsTrust::from_pem(&peer.pem).unwrap();
    let address = peer.address;
    let endpoint = || DotEndpoint {
        sources: OutboundSources::default(),
        peer: address,
        name: "localhost",
        trust: &trust,
    };
    let budget = Arc::new(ConnectionBudget::default());
    let pool = DotPool::with_budget(budget.clone());
    let options = policy(1, 1, 10000, 60000);
    let mut first = pool
        .checkout_with_settings(0u8, endpoint(), options, deadline())
        .await
        .unwrap();
    peer.event(Event::Accepted(1)).await;
    echo(first.stream(), 1).await;
    assert_eq!(peer.requests.recv().await.unwrap(), message(1));
    first.recycle();
    let mut reused = pool
        .checkout_with_settings(0, endpoint(), options, deadline())
        .await
        .unwrap();
    echo(reused.stream(), 2).await;
    reused.recycle();
    assert!(peer.events.try_recv().is_err());
    let mut isolated = pool
        .checkout_with_settings(1, endpoint(), options, deadline())
        .await
        .unwrap();
    peer.event(Event::Closed(1)).await;
    peer.event(Event::Accepted(2)).await;
    echo(isolated.stream(), 3).await;
    let before = tdns_transport::transport_counters().get(
        tdns_transport::Transport::Dot,
        tdns_transport::TransportEvent::UpstreamTimeout,
    );
    let waiting = pool
        .checkout_with_settings(
            2,
            endpoint(),
            options,
            Instant::now() + Duration::from_millis(30),
        )
        .await;
    assert_eq!(waiting.err().unwrap().kind(), io::ErrorKind::TimedOut);
    assert_eq!(
        tdns_transport::transport_counters().get(
            tdns_transport::Transport::Dot,
            tdns_transport::TransportEvent::UpstreamTimeout
        ) - before,
        1
    );
    assert!(peer.events.try_recv().is_err());
    echo(isolated.stream(), 4).await;
    drop(isolated);
    peer.event(Event::Closed(2)).await;
    let mut recovery = pool
        .checkout_with_settings(1, endpoint(), options, deadline())
        .await
        .unwrap();
    peer.event(Event::Accepted(3)).await;
    echo(recovery.stream(), 5).await;
    drop(recovery);
    peer.event(Event::Closed(3)).await;
    assert_eq!(
        budget
            .upstream(tdns_transport::Transport::Dot, address, options)
            .unwrap()
            .reserved(),
        0
    );
    let mut idle_peer = Peer::start(Protocol::Dot, 1, false).await;
    peer.finish().await;
    let idle_trust = TlsTrust::from_pem(&idle_peer.pem).unwrap();
    let mut lease = pool
        .checkout_with_settings(
            0,
            DotEndpoint {
                sources: OutboundSources::default(),
                peer: idle_peer.address,
                name: "localhost",
                trust: &idle_trust,
            },
            policy(1, 1, 30, 1000),
            deadline(),
        )
        .await
        .unwrap();
    idle_peer.event(Event::Accepted(1)).await;
    echo(lease.stream(), 6).await;
    lease.recycle();
    // No new checkout drives this closure: the expiry task owns retirement.
    idle_peer.event(Event::Closed(1)).await;
    idle_peer.finish().await;
}

#[tokio::test]
async fn s03_pool_lifecycle_001_doh_single_slot_rotates_views_and_drops_invalid_replies() {
    let mut peer = Peer::start(Protocol::H2, 1, false).await;
    let trust = TlsTrust::from_doh_pem(&peer.pem).unwrap();
    let address = peer.address;
    let uri: Uri = format!("https://localhost:{}/dns-query", address.port())
        .parse()
        .unwrap();
    let endpoint = || DohEndpoint {
        sources: OutboundSources::default(),
        peer: address,
        name: "localhost",
        uri: &uri,
        trust: &trust,
    };
    let budget = Arc::new(ConnectionBudget::default());
    let pool = DohPool::with_budget(budget.clone());
    let options = policy(1, 1, 10000, 60000);
    for id in 1..=2 {
        let input = message(id);
        let output = pool
            .exchange_with_settings(0u8, endpoint(), options, &input, deadline(), |wire, age| {
                assert_eq!(age, 0);
                (wire, true)
            })
            .await
            .unwrap();
        assert_eq!(output, input);
    }
    peer.event(Event::Accepted(1)).await;
    assert!(peer.events.try_recv().is_err());
    let output = pool
        .exchange_with_settings(
            1,
            endpoint(),
            options,
            &message(3),
            deadline(),
            |wire, _| (wire, true),
        )
        .await
        .unwrap();
    assert_eq!(output, message(3));
    peer.event(Event::Closed(1)).await;
    peer.event(Event::Accepted(2)).await;
    pool.exchange_with_settings(
        1,
        endpoint(),
        options,
        &message(4),
        deadline(),
        |wire, _| (wire, false),
    )
    .await
    .unwrap();
    peer.event(Event::Closed(2)).await;
    pool.exchange_with_settings(
        1,
        endpoint(),
        options,
        &message(5),
        deadline(),
        |wire, _| (wire, true),
    )
    .await
    .unwrap();
    peer.event(Event::Accepted(3)).await;
    drop(pool);
    peer.event(Event::Closed(3)).await;
    assert_eq!(
        budget
            .upstream(tdns_transport::Transport::Doh2, address, options)
            .unwrap()
            .reserved(),
        0
    );
    peer.finish().await;
}

#[tokio::test]
async fn s03_pool_lifecycle_001_idle_limit_and_age_retire_without_interrupting_a_lease() {
    let mut peer = Peer::start(Protocol::Dot, 2, false).await;
    let address = peer.address;
    let trust = TlsTrust::from_pem(&peer.pem).unwrap();
    let endpoint = || DotEndpoint {
        sources: OutboundSources::default(),
        peer: address,
        name: "localhost",
        trust: &trust,
    };
    let pool = DotPool::default();
    let settings = policy(2, 1, 10000, 60000);
    let mut first = pool
        .checkout_with_settings(0u8, endpoint(), settings, deadline())
        .await
        .unwrap();
    let mut second = pool
        .checkout_with_settings(1, endpoint(), settings, deadline())
        .await
        .unwrap();
    peer.event(Event::Accepted(1)).await;
    peer.event(Event::Accepted(2)).await;
    echo(first.stream(), 1).await;
    echo(second.stream(), 2).await;
    first.recycle();
    second.recycle();
    peer.event(Event::Closed(1)).await;
    let mut reused = pool
        .checkout_with_settings(1, endpoint(), settings, deadline())
        .await
        .unwrap();
    echo(reused.stream(), 3).await;
    assert!(peer.events.try_recv().is_err());
    drop(reused);
    peer.event(Event::Closed(2)).await;
    let prior = peer;
    let mut peer = Peer::start(Protocol::Dot, 1, false).await;
    prior.finish().await;
    let trust = TlsTrust::from_pem(&peer.pem).unwrap();
    let mut active = pool
        .checkout_with_settings(
            0,
            DotEndpoint {
                sources: OutboundSources::default(),
                peer: peer.address,
                name: "localhost",
                trust: &trust,
            },
            policy(1, 1, 1000, 20),
            deadline(),
        )
        .await
        .unwrap();
    peer.event(Event::Accepted(1)).await;
    echo(active.stream(), 4).await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(peer.events.try_recv().is_err());
    echo(active.stream(), 5).await; // an admitted exchange may finish beyond maxAge
    active.recycle();
    peer.event(Event::Closed(1)).await;
    peer.finish().await;
}

#[tokio::test]
async fn s03_pool_lifecycle_001_http1_fallback_keeps_the_same_single_slot_budget() {
    let mut peer = Peer::start(Protocol::Http1, 1, false).await;
    let trust = TlsTrust::from_doh_pem(&peer.pem).unwrap();
    let address = peer.address;
    let uri: Uri = format!("https://localhost:{}/dns-query", address.port())
        .parse()
        .unwrap();
    let endpoint = || DohEndpoint {
        sources: OutboundSources::default(),
        peer: address,
        name: "localhost",
        uri: &uri,
        trust: &trust,
    };
    let budget = Arc::new(ConnectionBudget::default());
    let pool = DohPool::with_budget(budget.clone());
    let settings = policy(1, 1, 10000, 60000);
    for id in 1..=2 {
        let output = pool
            .exchange_with_settings(
                0u8,
                endpoint(),
                settings,
                &message(id),
                deadline(),
                |wire, _| (wire, true),
            )
            .await
            .unwrap();
        assert_eq!(output, message(id));
        peer.event(Event::Accepted(id as usize)).await;
        peer.event(Event::Closed(id as usize)).await;
    }
    drop(pool);
    tokio::task::yield_now().await;
    assert_eq!(
        budget
            .upstream(tdns_transport::Transport::Doh2, address, settings)
            .unwrap()
            .reserved(),
        0
    );
    peer.finish().await;
}

#[tokio::test]
async fn s03_pool_lifecycle_001_dot_retains_two_correlated_connections_in_one_view() {
    let mut peer = Peer::start(Protocol::Dot, 2, false).await;
    let address = peer.address;
    let trust = TlsTrust::from_pem(&peer.pem).unwrap();
    let endpoint = || DotEndpoint {
        sources: OutboundSources::default(),
        peer: address,
        name: "localhost",
        trust: &trust,
    };
    let pool = DotPool::default();
    let settings = policy(2, 2, 10000, 60000);
    for first_id in [1, 3] {
        let mut first = pool
            .checkout_with_settings(0u8, endpoint(), settings, deadline())
            .await
            .unwrap();
        let mut second = pool
            .checkout_with_settings(0, endpoint(), settings, deadline())
            .await
            .unwrap();
        echo(first.stream(), first_id).await;
        echo(second.stream(), first_id + 1).await;
        first.recycle();
        second.recycle();
        if first_id == 1 {
            peer.event(Event::Accepted(1)).await;
            peer.event(Event::Accepted(2)).await;
        }
        assert!(peer.events.try_recv().is_err());
    }
    drop(pool);
    let first = timeout(WINDOW, peer.events.recv()).await.unwrap().unwrap();
    let second = timeout(WINDOW, peer.events.recv()).await.unwrap().unwrap();
    assert!(matches!(
        (first, second),
        (Event::Closed(1), Event::Closed(2)) | (Event::Closed(2), Event::Closed(1))
    ));
    peer.finish().await;
}

#[tokio::test]
async fn s03_pool_lifecycle_001_doh_retains_two_correlated_connections_in_one_view() {
    let mut peer = Peer::start(Protocol::H2, 2, false).await;
    let address = peer.address;
    let trust = TlsTrust::from_doh_pem(&peer.pem).unwrap();
    let uri: Uri = format!("https://localhost:{}/dns-query", address.port())
        .parse()
        .unwrap();
    let endpoint = || DohEndpoint {
        sources: OutboundSources::default(),
        peer: address,
        name: "localhost",
        uri: &uri,
        trust: &trust,
    };
    let pool = DohPool::default();
    let settings = policy(2, 2, 10000, 60000);
    for first_id in [1, 3] {
        let first = message(first_id);
        let second = message(first_id + 1);
        let (one, two) = tokio::join!(
            pool.exchange_with_settings(
                0u8,
                endpoint(),
                settings,
                &first,
                deadline(),
                |wire, _| (wire, true)
            ),
            pool.exchange_with_settings(0, endpoint(), settings, &second, deadline(), |wire, _| (
                wire, true
            ))
        );
        assert_eq!(one.unwrap(), first);
        assert_eq!(two.unwrap(), second);
        if first_id == 1 {
            peer.event(Event::Accepted(1)).await;
            peer.event(Event::Accepted(2)).await;
        }
        assert!(peer.events.try_recv().is_err());
    }
    drop(pool);
    let first = timeout(WINDOW, peer.events.recv()).await.unwrap().unwrap();
    let second = timeout(WINDOW, peer.events.recv()).await.unwrap().unwrap();
    assert!(matches!(
        (first, second),
        (Event::Closed(1), Event::Closed(2)) | (Event::Closed(2), Event::Closed(1))
    ));
    peer.finish().await;
}

fn doq_settings(connections: usize, idle: usize) -> ConnectionPoolSettings {
    policy(connections, idle, 10000, 60000)
}

#[tokio::test]
async fn s01_resource_quic_001_shared_pools_count_sockets_through_reuse_and_draining() {
    let mut peer = Peer::start(Protocol::Doq, 2, false).await;
    let trust = DoqTrust::from_pem(&peer.pem).unwrap();
    let endpoint = DoqEndpoint {
        trust: &trust,
        sources: OutboundSources::default(),
        peer: peer.address,
        name: "localhost",
    };
    let budget = Arc::new(ConnectionBudget::default());
    let monitor = budget.quic_socket_monitor();
    let pool = Arc::new(DoqPool::with_budget(budget.clone()));
    let alias = pool.clone();
    let options = doq_settings(2, 2);
    doq_echo(&pool, 0, endpoint, options, 1).await;
    peer.event(Event::Accepted(1)).await;
    assert_eq!(monitor.snapshot().udp_sockets, 1);
    doq_echo(&alias, 0, endpoint, options, 2).await;
    assert_eq!(monitor.snapshot().udp_sockets, 1);
    assert!(peer.events.try_recv().is_err());
    doq_echo(&pool, 1, endpoint, options, 3).await;
    peer.event(Event::Accepted(2)).await;
    assert_eq!(monitor.snapshot().udp_sockets, 2);
    drop(pool);
    assert_eq!(monitor.snapshot().udp_sockets, 2);
    drop(alias);
    // Drop schedules draining; the driver still owns both UDP sockets.
    assert_eq!(monitor.snapshot().udp_sockets, 2);
    timeout(WINDOW, async {
        while monitor.snapshot().udp_sockets != 0 || !budget.snapshot().quiescent() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let mut closed = vec![];
    for _ in 0..2 {
        let Event::Closed(id) = timeout(WINDOW, peer.events.recv()).await.unwrap().unwrap() else {
            panic!("unexpected new connection");
        };
        closed.push(id);
    }
    closed.sort();
    assert_eq!(closed, [1, 2]);
    peer.finish().await;
}

#[tokio::test]
async fn s01_resource_quic_001_cancelled_handshake_releases_socket_and_capacity() {
    let peer = Peer::start(Protocol::Doq, 1, false).await;
    let trust = DoqTrust::from_pem(&peer.pem).unwrap();
    let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let budget = Arc::new(ConnectionBudget::default());
    let monitor = budget.quic_socket_monitor();
    let pool = DoqPool::with_budget(budget.clone());
    let query = message(0);
    let mut request = Box::pin(pool.exchange_with_settings(
        0u8,
        DoqEndpoint {
            trust: &trust,
            sources: OutboundSources::default(),
            peer: sink.local_addr().unwrap(),
            name: "localhost",
        },
        doq_settings(1, 1),
        &query,
        deadline(),
        true,
    ));
    let mut packet = [0; 2048];
    let (_, address) = tokio::select! {
        result = &mut request => panic!("handshake unexpectedly completed: {result:?}"),
        result = timeout(WINDOW, sink.recv_from(&mut packet)) => result.unwrap().unwrap(),
    };
    assert_eq!(monitor.snapshot().udp_sockets, 1);
    assert_eq!(budget.snapshot().reserved, 1);
    drop(request);
    drop(pool);
    timeout(2 * WINDOW, async {
        while monitor.snapshot().udp_sockets != 0 || !budget.snapshot().quiescent() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    // The monitor remains alive; the source socket is nevertheless closed.
    std::net::UdpSocket::bind(address).unwrap();
    peer.finish().await;
}
async fn doq_echo(
    pool: &DoqPool<u8>,
    scope: u8,
    endpoint: DoqEndpoint<'_>,
    settings: ConnectionPoolSettings,
    marker: u8,
) {
    let mut query = [0; 12];
    query[2] = marker;
    assert_eq!(
        pool.exchange_with_settings(scope, endpoint, settings, &query, deadline(), true)
            .await
            .unwrap(),
        query
    );
}

#[tokio::test]
async fn s03_pool_lifecycle_001_doq_idle_limits_retire_only_the_oldest_private_session() {
    let mut peer = Peer::start(Protocol::Doq, 3, false).await;
    let trust = DoqTrust::from_pem(&peer.pem).unwrap();
    let endpoint = DoqEndpoint {
        trust: &trust,
        sources: OutboundSources::default(),
        peer: peer.address,
        name: "localhost",
    };
    let pool = DoqPool::default();
    let options = doq_settings(3, 2);
    for scope in 1..=3 {
        doq_echo(&pool, scope, endpoint, options, scope).await;
        peer.event(Event::Accepted(scope.into())).await;
    }
    peer.event(Event::Closed(1)).await;
    doq_echo(&pool, 2, endpoint, options, 4).await;
    assert!(peer.events.try_recv().is_err());
    doq_echo(&pool, 1, endpoint, options, 5).await;
    peer.event(Event::Accepted(4)).await;
    peer.event(Event::Closed(3)).await;
    for marker in 1..=5 {
        let observed = timeout(Duration::from_secs(3), peer.requests.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(observed[2], marker);
    }
    drop(pool);
    let mut closed = vec![];
    for _ in 0..2 {
        let Event::Closed(id) = timeout(Duration::from_secs(3), peer.events.recv())
            .await
            .unwrap()
            .unwrap()
        else {
            panic!("unexpected new connection")
        };
        closed.push(id);
    }
    closed.sort();
    assert_eq!(closed, [2, 4]);
    assert!(peer.requests.try_recv().is_err());
    peer.finish().await;
}

#[tokio::test]
async fn s03_pool_lifecycle_001_doq_shared_budget_retires_idle_sessions_in_another_pool() {
    let mut peer = Peer::start(Protocol::Doq, 1, false).await;
    let trust = DoqTrust::from_pem(&peer.pem).unwrap();
    let endpoint = DoqEndpoint {
        trust: &trust,
        sources: OutboundSources::default(),
        peer: peer.address,
        name: "localhost",
    };
    let budget = Arc::new(ConnectionBudget::default());
    let one = DoqPool::with_budget(budget.clone());
    let two = DoqPool::with_budget(budget.clone());
    let options = doq_settings(1, 1);
    doq_echo(&one, 0, endpoint, options, 1).await;
    peer.event(Event::Accepted(1)).await;
    doq_echo(&two, 0, endpoint, options, 2).await;
    peer.event(Event::Closed(1)).await;
    peer.event(Event::Accepted(2)).await;
    let mapped = DoqEndpoint {
        peer: format!("[::ffff:127.0.0.1]:{}", peer.address.port())
            .parse()
            .unwrap(),
        ..endpoint
    };
    doq_echo(&one, 1, mapped, options, 3).await;
    peer.event(Event::Closed(2)).await;
    peer.event(Event::Accepted(3)).await;
    assert!(peer.events.try_recv().is_err());
    drop(one);
    drop(two);
    peer.event(Event::Closed(3)).await;
    peer.finish().await;
}
