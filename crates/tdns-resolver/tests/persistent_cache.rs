use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hickory_resolver::proto::{
    op::{Edns, Message, MessageType, OpCode, Query},
    rr::{
        Name, RData, Record, RecordType,
        rdata::A,
        rdata::opt::{ClientSubnet, EdnsCode, EdnsOption},
    },
};
use sha2::{Digest, Sha256};
use tdns_cache::{CacheLimits, Namespace};
use tdns_resolver::{
    ForwarderLimits, PeerForwarder, PeerProtocol, PersistentCacheRestore, StalePolicy,
    resolve_first_success,
};
use tdns_transport::OutboundSources;
use tdns_wire::datagram::Datagram;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use tokio::time::Instant;

struct TempDirectory(std::path::PathBuf);

impl TempDirectory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "tdns-cache-persist-{}-{}",
            std::process::id(),
            TEMP_ID.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self(path)
    }
}

impl Drop for TempDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn write_private(path: &std::path::Path, data: &[u8]) {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).unwrap();
    use std::io::Write;
    file.write_all(data).unwrap();
    file.sync_all().unwrap();
}

fn checked_snapshot(mut payload: Vec<u8>) -> Vec<u8> {
    let checksum: [u8; 32] = Sha256::digest(&payload).into();
    payload.extend_from_slice(&checksum);
    payload
}

static TEMP_ID: AtomicUsize = AtomicUsize::new(1);

fn limits() -> ForwarderLimits {
    ForwarderLimits {
        cache: CacheLimits {
            entries: NonZeroUsize::new(8).unwrap(),
            bytes: NonZeroUsize::new(4096).unwrap(),
        },
        active: NonZeroUsize::new(2).unwrap(),
        waiters: NonZeroUsize::new(4).unwrap(),
        udp_payload: 1232,
        max_ecs_v4: 24,
        max_ecs_v6: 56,
    }
}

#[test]
fn s05_cache_persistence_001_rejects_a_path_that_does_not_name_a_file() {
    let forwarder = PeerForwarder::new(
        "127.0.0.1:53".parse().unwrap(),
        OutboundSources::default(),
        limits(),
    )
    .unwrap();
    let error = match forwarder.with_persistent_cache("", [0x41; 32]) {
        Ok(_) => panic!("empty persistence path should be rejected"),
        Err(error) => error,
    };
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(error.to_string(), "cache snapshot path must name a file");
}

fn namespace() -> Namespace {
    Namespace {
        policy_view: 7,
        route: 9,
        route_generation: 1,
        validation_policy: 0,
        validation_generation: 1,
        policy_generation: 1,
    }
}

fn query(id: u16) -> Datagram {
    query_name(id, "persist.example.")
}

fn query_name(id: u16, name: &str) -> Datagram {
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    Datagram::decode(&message.to_vec().unwrap()).unwrap()
}

fn ecs_query(id: u16, address: Ipv4Addr) -> Datagram {
    let mut message = Message::from_vec(
        &query_name(id, "scoped.persist.example.")
            .encode_internal()
            .unwrap(),
    )
    .unwrap();
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    edns.options_mut()
        .insert(EdnsOption::Subnet(ClientSubnet::new(address.into(), 24, 0)));
    message.edns = Some(edns);
    Datagram::decode(&message.to_vec().unwrap()).unwrap()
}

async fn peer() -> (std::net::SocketAddr, Arc<AtomicUsize>, JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let requests = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&requests);
    let task = tokio::spawn(async move {
        let mut bytes = vec![0; u16::MAX as usize];
        loop {
            let (size, client) = socket.recv_from(&mut bytes).await.unwrap();
            counter.fetch_add(1, Ordering::Relaxed);
            let query = Message::from_vec(&bytes[..size]).unwrap();
            let mut answer = Message::new(
                query.metadata.id,
                MessageType::Response,
                query.metadata.op_code,
            );
            answer.queries.clone_from(&query.queries);
            answer.metadata.recursion_available = true;
            answer.add_answer(Record::from_rdata(
                query.queries[0].name.clone(),
                60,
                RData::A(A(Ipv4Addr::new(192, 0, 2, 60))),
            ));
            socket
                .send_to(&answer.to_vec().unwrap(), client)
                .await
                .unwrap();
        }
    });
    (address, requests, task)
}

#[tokio::test]
async fn s05_cache_persistence_001_periodic_writes_follow_cache_and_policy_changes() {
    let temp = TempDirectory::new();
    let path = temp.0.join("periodic.cache");
    let (address, requests, task) = peer().await;
    let base = PeerForwarder::new(address, OutboundSources::default(), limits()).unwrap();
    assert!(!base.persist_cache_if_changed().await.unwrap());
    let (forwarder, _) = base.with_persistent_cache(&path, [1; 32]).unwrap();
    let other = forwarder.clone();
    let (first, second) = tokio::join!(
        forwarder.persist_cache_if_changed(),
        other.persist_cache_if_changed()
    );
    assert_ne!(first.unwrap(), second.unwrap());
    assert_eq!(&std::fs::read(&path).unwrap()[48..52], &0u32.to_be_bytes());

    for id in [801, 802] {
        let reply = other
            .resolve(
                &query(id),
                "127.0.0.31".parse().unwrap(),
                namespace(),
                Instant::now() + Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(reply.id(), id);
        assert_eq!(
            forwarder.persist_cache_if_changed().await.unwrap(),
            id == 801
        );
    }
    assert_eq!(requests.load(Ordering::Relaxed), 1);
    task.abort();

    other.update_persistent_cache_policy([2; 32]).unwrap();
    assert!(forwarder.persist_cache_if_changed().await.unwrap());
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(&bytes[8..40], &[2; 32]);
    assert_eq!(&bytes[48..52], &1u32.to_be_bytes());
    other.update_persistent_cache_policy([2; 32]).unwrap();
    assert!(!forwarder.persist_cache_if_changed().await.unwrap());

    std::fs::remove_file(&path).unwrap();
    forwarder.persist_cache().await.unwrap();
    assert!(path.is_file(), "explicit saves must always publish");
}

#[tokio::test]
async fn s05_cache_persistence_001_failed_write_is_retried_without_another_change() {
    let temp = TempDirectory::new();
    let path = temp.0.join("retry.cache");
    let (forwarder, _) = PeerForwarder::new(
        "127.0.0.1:53".parse().unwrap(),
        OutboundSources::default(),
        limits(),
    )
    .unwrap()
    .with_persistent_cache(&path, [1; 32])
    .unwrap();
    std::fs::create_dir(&path).unwrap();
    assert!(forwarder.persist_cache_if_changed().await.is_err());
    std::fs::remove_dir(&path).unwrap();
    assert!(forwarder.persist_cache_if_changed().await.unwrap());
    assert!(!forwarder.persist_cache_if_changed().await.unwrap());
    assert!(path.is_file());
}

#[tokio::test]
async fn s05_cache_persistence_001_restores_fresh_answers_and_rejects_bad_state() {
    let temp = TempDirectory::new();
    let path = temp.0.join("answers.cache");
    let (peer, requests, peer_task) = peer().await;
    let policy = [0x51; 32];
    let first = PeerForwarder::new(peer, OutboundSources::default(), limits())
        .unwrap()
        .with_persistent_cache(&path, policy)
        .unwrap();
    assert_eq!(first.1, PersistentCacheRestore::Missing);
    let first = first.0;
    let client: IpAddr = "127.0.0.31".parse().unwrap();
    let answer = first
        .resolve(
            &query(701),
            client,
            namespace(),
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(answer.id(), 701);
    assert_eq!(requests.load(Ordering::Relaxed), 1);
    first.persist_cache().await.unwrap();
    drop(first);

    let published = std::fs::read(&path).unwrap();
    assert_eq!(&published[..8], b"TDNSPC02");

    // Version 1 snapshots did not carry a route marker. Keep them readable so
    // upgrading the experimental writer does not discard a valid single-peer
    // snapshot at the next restart.
    let mut legacy_payload = published[..published.len() - 32].to_vec();
    legacy_payload[..8].copy_from_slice(b"TDNSPC01");
    let route_marker = 52 + 48 + 2 + "persist.example.".len() + 2 + 2 + 7 + 1 + 1;
    assert_eq!(legacy_payload.remove(route_marker), 0);
    let legacy_path = temp.0.join("legacy-v1.cache");
    write_private(&legacy_path, &checked_snapshot(legacy_payload));
    let legacy = PeerForwarder::new(peer, OutboundSources::default(), limits())
        .unwrap()
        .with_persistent_cache(&legacy_path, policy)
        .unwrap();
    assert_eq!(legacy.1, PersistentCacheRestore::Restored(1));
    assert_eq!(
        legacy
            .0
            .resolve(
                &query(703),
                client,
                namespace(),
                Instant::now() + Duration::from_secs(2),
            )
            .await
            .unwrap()
            .id(),
        703
    );
    assert_eq!(requests.load(Ordering::Relaxed), 1);

    let abandoned = temp.0.join(".answers.cache.crashed.tmp");
    write_private(&abandoned, b"unfinished snapshot");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    let second = PeerForwarder::new(peer, OutboundSources::default(), limits())
        .unwrap()
        .with_persistent_cache(&path, policy)
        .unwrap();
    assert_eq!(second.1, PersistentCacheRestore::Restored(1));
    let answer = second
        .0
        .resolve(
            &query(702),
            client,
            namespace(),
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(answer.id(), 702);
    assert_eq!(requests.load(Ordering::Relaxed), 1);

    let corrupt_path = temp.0.join("corrupt.cache");
    let mut corrupt = published.clone();
    corrupt[50] ^= 0x80;
    write_private(&corrupt_path, &corrupt);
    let corrupt = PeerForwarder::new(peer, OutboundSources::default(), limits())
        .unwrap()
        .with_persistent_cache(&corrupt_path, policy)
        .unwrap();
    assert_eq!(
        corrupt.1,
        PersistentCacheRestore::Rejected("snapshot checksum mismatch")
    );

    let truncated_path = temp.0.join("truncated.cache");
    write_private(&truncated_path, &published[..published.len() - 3]);
    let truncated = PeerForwarder::new(peer, OutboundSources::default(), limits())
        .unwrap()
        .with_persistent_cache(&truncated_path, policy)
        .unwrap();
    assert_eq!(
        truncated.1,
        PersistentCacheRestore::Rejected("snapshot checksum mismatch")
    );

    let version_path = temp.0.join("version.cache");
    let mut version = published[..published.len() - 32].to_vec();
    version[0] ^= 0x01;
    write_private(&version_path, &checked_snapshot(version));
    let version = PeerForwarder::new(peer, OutboundSources::default(), limits())
        .unwrap()
        .with_persistent_cache(&version_path, policy)
        .unwrap();
    assert_eq!(
        version.1,
        PersistentCacheRestore::Rejected("invalid snapshot header")
    );

    let trailing_path = temp.0.join("trailing.cache");
    let mut trailing = published[..published.len() - 32].to_vec();
    trailing.push(0);
    write_private(&trailing_path, &checked_snapshot(trailing));
    let trailing = PeerForwarder::new(peer, OutboundSources::default(), limits())
        .unwrap()
        .with_persistent_cache(&trailing_path, policy)
        .unwrap();
    assert_eq!(
        trailing.1,
        PersistentCacheRestore::Rejected("trailing snapshot data")
    );

    let short_record_path = temp.0.join("short-record.cache");
    let mut short_record = published[..published.len() - 32].to_vec();
    short_record[48..52].copy_from_slice(&2_u32.to_be_bytes());
    write_private(&short_record_path, &checked_snapshot(short_record));
    let short_record = PeerForwarder::new(peer, OutboundSources::default(), limits())
        .unwrap()
        .with_persistent_cache(&short_record_path, policy)
        .unwrap();
    assert_eq!(
        short_record.1,
        PersistentCacheRestore::Rejected("truncated snapshot")
    );

    let rollback_path = temp.0.join("rollback.cache");
    let mut rollback = published.clone();
    let future = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
        + 10_000;
    rollback[40..48].copy_from_slice(&future.to_be_bytes());
    let checksum_start = rollback.len() - 32;
    let checksum: [u8; 32] = Sha256::digest(&rollback[..checksum_start]).into();
    rollback[checksum_start..].copy_from_slice(&checksum);
    write_private(&rollback_path, &rollback);
    let clock_rollback = PeerForwarder::new(peer, OutboundSources::default(), limits())
        .unwrap()
        .with_persistent_cache(&rollback_path, policy)
        .unwrap();
    assert_eq!(
        clock_rollback.1,
        PersistentCacheRestore::Rejected("wall clock moved backwards")
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let public_path = temp.0.join("public.cache");
        write_private(&public_path, &published);
        std::fs::set_permissions(&public_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let public = PeerForwarder::new(peer, OutboundSources::default(), limits())
            .unwrap()
            .with_persistent_cache(&public_path, policy)
            .unwrap();
        assert_eq!(
            public.1,
            PersistentCacheRestore::Rejected("file permissions are not private")
        );

        let symlink_path = temp.0.join("linked.cache");
        symlink(&path, &symlink_path).unwrap();
        let linked = PeerForwarder::new(peer, OutboundSources::default(), limits())
            .unwrap()
            .with_persistent_cache(&symlink_path, policy)
            .unwrap();
        assert_eq!(
            linked.1,
            PersistentCacheRestore::Rejected("not a regular file")
        );
    }

    let changed = PeerForwarder::new(peer, OutboundSources::default(), limits())
        .unwrap()
        .with_persistent_cache(&path, [0x52; 32])
        .unwrap();
    assert_eq!(changed.1, PersistentCacheRestore::PolicyMismatch);
    assert_eq!(changed.0.cache_entries().await, 0);
    peer_task.abort();
}

#[tokio::test]
async fn s05_cache_persistence_001_restores_the_configured_sieve_policy() {
    let temp = TempDirectory::new();
    let path = temp.0.join("sieve.cache");
    let (peer, requests, peer_task) = peer().await;
    let mut limits = limits();
    limits.cache.entries = NonZeroUsize::new(2).unwrap();
    let first = PeerForwarder::with_protocol_and_eviction(
        peer,
        PeerProtocol::Udp,
        OutboundSources::default(),
        limits,
        true,
    )
    .unwrap()
    .with_persistent_cache(&path, [0x61; 32])
    .unwrap()
    .0;
    let client: IpAddr = "127.0.0.32".parse().unwrap();
    for (id, name) in [(7101, "a.persist.example."), (7102, "b.persist.example.")] {
        first
            .resolve(
                &query_name(id, name),
                client,
                namespace(),
                Instant::now() + Duration::from_secs(2),
            )
            .await
            .unwrap();
    }
    assert_eq!(requests.load(Ordering::Relaxed), 2);
    first.persist_cache().await.unwrap();

    let second = PeerForwarder::with_protocol_and_eviction(
        peer,
        PeerProtocol::Udp,
        OutboundSources::default(),
        limits,
        true,
    )
    .unwrap()
    .with_persistent_cache(&path, [0x61; 32])
    .unwrap();
    assert_eq!(second.1, PersistentCacheRestore::Restored(2));
    let forwarder = second.0;
    assert_eq!(
        forwarder
            .resolve(
                &query_name(7103, "a.persist.example."),
                client,
                namespace(),
                Instant::now() + Duration::from_secs(2),
            )
            .await
            .unwrap()
            .id(),
        7103
    );
    forwarder
        .resolve(
            &query_name(7104, "c.persist.example."),
            client,
            namespace(),
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(requests.load(Ordering::Relaxed), 3);
    forwarder
        .resolve(
            &query_name(7105, "a.persist.example."),
            client,
            namespace(),
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(requests.load(Ordering::Relaxed), 3);
    forwarder
        .resolve(
            &query_name(7106, "b.persist.example."),
            client,
            namespace(),
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(requests.load(Ordering::Relaxed), 4);
    peer_task.abort();
}

#[tokio::test]
async fn s05_cache_persistence_001_restores_ecs_scope_identity_and_expiry_selection() {
    let temp = TempDirectory::new();
    let path = temp.0.join("ecs.cache");
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = socket.local_addr().unwrap();
    let requests = Arc::new(AtomicUsize::new(0));
    let peer_requests = Arc::clone(&requests);
    let peer_task = tokio::spawn(async move {
        let mut bytes = vec![0; u16::MAX as usize];
        loop {
            let Ok((size, client)) = socket.recv_from(&mut bytes).await else {
                return;
            };
            peer_requests.fetch_add(1, Ordering::Relaxed);
            let query = Message::from_vec(&bytes[..size]).unwrap();
            let Some(EdnsOption::Subnet(subnet)) = query
                .edns
                .as_ref()
                .and_then(|edns| edns.options().get(EdnsCode::Subnet))
            else {
                panic!("expected ECS in the persisted resolver query");
            };
            let subnet = *subnet;
            let mut answer = Message::new(
                query.metadata.id,
                MessageType::Response,
                query.metadata.op_code,
            );
            answer.queries.clone_from(&query.queries);
            answer.metadata.recursion_available = true;
            answer.add_answer(Record::from_rdata(
                query.queries[0].name.clone(),
                60,
                RData::A(A(Ipv4Addr::new(192, 0, 2, 60))),
            ));
            let mut edns = Edns::new();
            edns.set_max_payload(1232);
            edns.options_mut()
                .insert(EdnsOption::Subnet(ClientSubnet::new(
                    subnet.addr(),
                    subnet.source_prefix(),
                    24,
                )));
            answer.edns = Some(edns);
            socket
                .send_to(&answer.to_vec().unwrap(), client)
                .await
                .unwrap();
        }
    });
    let policy = [0x71; 32];
    let first = PeerForwarder::new(peer, OutboundSources::default(), limits())
        .unwrap()
        .with_persistent_cache(&path, policy)
        .unwrap()
        .0;
    let client: IpAddr = "127.0.0.33".parse().unwrap();
    first
        .resolve(
            &ecs_query(7201, Ipv4Addr::new(198, 51, 100, 8)),
            client,
            namespace(),
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(requests.load(Ordering::Relaxed), 1);
    first.persist_cache().await.unwrap();

    let restored = PeerForwarder::new(peer, OutboundSources::default(), limits())
        .unwrap()
        .with_persistent_cache(&path, policy)
        .unwrap();
    assert_eq!(restored.1, PersistentCacheRestore::Restored(1));
    let second = restored.0;
    second
        .resolve(
            &ecs_query(7202, Ipv4Addr::new(198, 51, 100, 99)),
            client,
            namespace(),
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(requests.load(Ordering::Relaxed), 1);
    second
        .resolve(
            &ecs_query(7203, Ipv4Addr::new(198, 51, 101, 8)),
            client,
            namespace(),
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(requests.load(Ordering::Relaxed), 2);
    peer_task.abort();
}

#[tokio::test]
async fn s05_cache_persistence_001_restores_only_the_exact_ordered_multi_peer_route() {
    let temp = TempDirectory::new();
    let path = temp.0.join("multi-peer.cache");
    let (first_peer, first_requests, first_task) = peer().await;
    let (second_peer, second_requests, second_task) = peer().await;
    let stale = StalePolicy {
        window: Duration::from_secs(30),
        wait: Duration::from_millis(100),
        reply_ttl: 30,
        retry_delay: Duration::from_secs(5),
    };
    let first = PeerForwarder::new(first_peer, OutboundSources::default(), limits())
        .unwrap()
        .with_stale_policy(stale)
        .unwrap()
        .with_persistent_cache(&path, [0x81; 32])
        .unwrap();
    assert_eq!(first.1, PersistentCacheRestore::Missing);
    let first = first.0;
    let client: IpAddr = "127.0.0.41".parse().unwrap();

    let answer = resolve_first_success(
        vec![
            (first.clone(), namespace()),
            (
                first.for_peer(second_peer, PeerProtocol::Udp).unwrap(),
                namespace(),
            ),
        ],
        &query(7301),
        client,
        Instant::now() + Duration::from_secs(2),
    )
    .await
    .unwrap();
    assert_eq!(answer.id(), 7301);
    let requests_after_initial =
        first_requests.load(Ordering::Relaxed) + second_requests.load(Ordering::Relaxed);
    assert!((1..=2).contains(&requests_after_initial));
    first.persist_cache().await.unwrap();
    let published = std::fs::read(&path).unwrap();
    assert_eq!(&published[..8], b"TDNSPC02");
    let route_marker = 52 + 48 + 2 + "persist.example.".len() + 2 + 2 + 7 + 1 + 1;
    assert_eq!(published[route_marker], 1);
    assert_eq!(published[route_marker + 1], 2);

    let mut invalid_route = published[..published.len() - 32].to_vec();
    invalid_route[route_marker + 1] = 0;
    let invalid_route_path = temp.0.join("invalid-route.cache");
    write_private(&invalid_route_path, &checked_snapshot(invalid_route));
    let invalid_route = PeerForwarder::new(first_peer, OutboundSources::default(), limits())
        .unwrap()
        .with_stale_policy(stale)
        .unwrap()
        .with_persistent_cache(&invalid_route_path, [0x81; 32])
        .unwrap();
    assert_eq!(
        invalid_route.1,
        PersistentCacheRestore::Rejected("invalid multi-peer target count")
    );
    assert_eq!(invalid_route.0.cache_entries().await, 0);
    drop(first);

    let restored = PeerForwarder::new(first_peer, OutboundSources::default(), limits())
        .unwrap()
        .with_stale_policy(stale)
        .unwrap()
        .with_persistent_cache(&path, [0x81; 32])
        .unwrap();
    assert_eq!(restored.1, PersistentCacheRestore::Restored(1));
    let restored = restored.0;
    let same_route = resolve_first_success(
        vec![
            (restored.clone(), namespace()),
            (
                restored.for_peer(second_peer, PeerProtocol::Udp).unwrap(),
                namespace(),
            ),
        ],
        &query(7302),
        client,
        Instant::now() + Duration::from_secs(2),
    )
    .await
    .unwrap();
    assert_eq!(same_route.id(), 7302);
    assert_eq!(
        first_requests.load(Ordering::Relaxed) + second_requests.load(Ordering::Relaxed),
        requests_after_initial,
        "the exact ordered route should hit its restored answer"
    );

    let reversed_route = resolve_first_success(
        vec![
            (
                restored.for_peer(second_peer, PeerProtocol::Udp).unwrap(),
                namespace(),
            ),
            (restored.clone(), namespace()),
        ],
        &query(7303),
        client,
        Instant::now() + Duration::from_secs(2),
    )
    .await
    .unwrap();
    assert_eq!(reversed_route.id(), 7303);
    let requests_after_reversed =
        first_requests.load(Ordering::Relaxed) + second_requests.load(Ordering::Relaxed);
    assert!(
        requests_after_reversed > requests_after_initial,
        "reordering peers must not reuse a route-specific answer"
    );

    let reversed_warm = resolve_first_success(
        vec![
            (
                restored.for_peer(second_peer, PeerProtocol::Udp).unwrap(),
                namespace(),
            ),
            (restored.clone(), namespace()),
        ],
        &query(7304),
        client,
        Instant::now() + Duration::from_secs(2),
    )
    .await
    .unwrap();
    assert_eq!(reversed_warm.id(), 7304);
    assert_eq!(
        first_requests.load(Ordering::Relaxed) + second_requests.load(Ordering::Relaxed),
        requests_after_reversed,
        "the newly observed reversed route should be warm on its next request"
    );
    first_task.abort();
    second_task.abort();
}
