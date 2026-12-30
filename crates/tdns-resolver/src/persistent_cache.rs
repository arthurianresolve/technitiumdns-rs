//! Opt-in persistence for the project-owned explicit-peer answer cache.
//!
//! The snapshot is a bounded, versioned binary file. It contains only fresh,
//! unsigned answers; multi-peer entries also retain the exact ordered route
//! identity. Its digest binds it to the daemon's effective forwarding policy
//! and its checksum detects truncation and accidental corruption.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};
use tdns_cache::ecs_cache::{ScopeUse, UpstreamEcsScope, classify_stored_scope};
use tdns_cache::{
    CacheKey, CacheLimits, CacheSnapshotEntry, Namespace, ScopedCache, SnapshotVersion,
};
use tdns_wire::datagram::Datagram;
use tokio::sync::{Mutex, OwnedMutexGuard};

use crate::{
    CachedReply, MAX_MULTI_TARGETS, MultiFlightKey, MultiTargetKey, PeerProtocol, QuestionKey,
    TlsKey,
};

type AnswerCache = ScopedCache<QuestionKey, Arc<CachedReply>>;

const MAGIC_V1: &[u8; 8] = b"TDNSPC01";
const MAGIC: &[u8; 8] = b"TDNSPC02";
const MAX_SNAPSHOT_BYTES: usize = 64 * 1024 * 1024;
const MAX_RECORDS: usize = 1_048_576;
const CLOCK_DRIFT_TOLERANCE_MS: u64 = 100;
static NEXT_TEMP: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PersistentCacheRestore {
    Missing,
    Restored(usize),
    PolicyMismatch,
    Rejected(&'static str),
}

pub(crate) struct PersistentCache {
    path: PathBuf,
    policy: RwLock<[u8; 32]>,
    writer: Arc<Mutex<Writer>>,
    limits: CacheLimits,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum SaveMode {
    Always,
    IfChanged,
}

/// Shared by all clones from snapshot selection through atomic publication.
/// Only a successful write can suppress the next periodic save.
struct Writer {
    clock: ClockGuard,
    published: Option<(SnapshotVersion, [u8; 32])>,
}

struct Snapshot {
    entries: Vec<CacheSnapshotEntry<QuestionKey, Arc<CachedReply>>>,
    version: SnapshotVersion,
    policy: [u8; 32],
    now_ms: u64,
    saved_wall_ms: u64,
}

/// Persistent backing for the native resolver's restricted unsigned answer
/// cache. It shares the explicit-peer snapshot codec and filesystem checks.
pub(crate) struct NativePersistentCache {
    persistence: Arc<PersistentCache>,
    cache: std::sync::Mutex<AnswerCache>,
    started: std::time::Instant,
}

/// A reply rebound to the current request with its original TTLs. Promotion
/// uses `age` to reconstruct the receive time and `remaining` to cap expiry.
pub(crate) struct NativePersistentHit {
    pub(crate) response: Datagram,
    pub(crate) age: Duration,
    pub(crate) remaining: Duration,
}

impl NativePersistentCache {
    pub(crate) fn open(
        path: impl Into<PathBuf>,
        policy: [u8; 32],
        limits: CacheLimits,
    ) -> io::Result<(Self, PersistentCacheRestore)> {
        let started = std::time::Instant::now();
        let (persistence, cache, status) = PersistentCache::open(path, policy, limits, false, 0)?;
        Ok((
            Self {
                persistence: Arc::new(persistence),
                cache: std::sync::Mutex::new(cache),
                started,
            },
            status,
        ))
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    pub(crate) fn limits(&self) -> (usize, usize) {
        (
            self.persistence.limits.entries.get(),
            self.persistence.limits.bytes.get(),
        )
    }

    pub(crate) fn try_usage(&self) -> Option<(usize, usize)> {
        let cache = self.cache.try_lock().ok()?;
        Some((cache.len(), cache.bytes()))
    }

    pub(crate) fn lookup(
        &self,
        key: &CacheKey<QuestionKey>,
        request: &Datagram,
        server_limit: u16,
    ) -> Option<NativePersistentHit> {
        let now_ms = self.now_ms();
        let cache = self.cache.lock().ok()?;
        let (hit, remaining_ms) =
            cache.lookup_with_remaining(key, IpAddr::V4(Ipv4Addr::UNSPECIFIED), None, now_ms)?;
        // Shape the reply exactly as the persisted wire path did, retaining
        // unaged TTLs so the native cache can carry the original clock.
        let response = hit
            .answer
            .response
            .rebind_cached_unsigned_address_after(
                &hit.answer.upstream_query,
                request,
                Duration::ZERO,
                server_limit,
            )
            .or_else(|| {
                hit.answer
                    .response
                    .rebind_cached_unsigned_negative_address_after(
                        &hit.answer.upstream_query,
                        request,
                        Duration::ZERO,
                        server_limit,
                    )
            })?;
        Some(NativePersistentHit {
            response,
            age: Duration::from_millis(hit.answer.age_at(now_ms)),
            remaining: Duration::from_millis(remaining_ms),
        })
    }

    pub(crate) fn insert(
        &self,
        key: CacheKey<QuestionKey>,
        query: Datagram,
        response: Datagram,
        ttl: u32,
        age_ms: u64,
    ) {
        let ttl_ms = u64::from(ttl).saturating_mul(1000);
        let Some(remaining_ms) = ttl_ms
            .checked_sub(age_ms)
            .filter(|remaining| *remaining > 0)
        else {
            return;
        };
        let query_bytes = match query.encode_internal() {
            Ok(bytes) => bytes,
            Err(_) => return,
        };
        let response_bytes = match response.encode_internal() {
            Ok(bytes) => bytes,
            Err(_) => return,
        };
        let now_ms = self.now_ms();
        let charge = retained_charge(&key, query_bytes.len(), response_bytes.len());
        let answer = Arc::new(CachedReply {
            upstream_query: query,
            response,
            stored_at_ms: now_ms,
            age_at_store_ms: age_ms,
        });
        if let Ok(mut cache) = self.cache.lock() {
            cache.insert(
                key,
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                0,
                32,
                UpstreamEcsScope::Absent,
                now_ms.saturating_add(remaining_ms),
                charge,
                answer,
            );
        }
    }

    pub(crate) async fn save(&self, mode: SaveMode) -> io::Result<bool> {
        let mut writer = Arc::clone(&self.persistence.writer).lock_owned().await;
        let snapshot = {
            let cache = self
                .cache
                .lock()
                .map_err(|_| io::Error::other("native cache lock poisoned"))?;
            self.persistence
                .capture(&mut writer, &cache, self.now_ms(), mode)?
        };
        self.persistence.publish(writer, snapshot).await
    }
}

impl PersistentCache {
    pub(crate) async fn save_peer(
        self: &Arc<Self>,
        peer: &crate::PeerForwarder,
        mode: SaveMode,
    ) -> io::Result<bool> {
        let mut writer = Arc::clone(&self.writer).lock_owned().await;
        let snapshot = {
            let cache = peer.cache.lock().await;
            self.capture(&mut writer, &cache, peer.now_ms(), mode)?
        };
        self.publish(writer, snapshot).await
    }

    pub(crate) fn open(
        path: impl Into<PathBuf>,
        policy: [u8; 32],
        limits: CacheLimits,
        sieve: bool,
        opened_mono_ms: u64,
    ) -> io::Result<(Self, AnswerCache, PersistentCacheRestore)> {
        let path = path.into();
        if path.file_name().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cache snapshot path must name a file",
            ));
        }
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        if !parent.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "cache snapshot directory does not exist",
            ));
        }
        let persistence = Self {
            path,
            policy: RwLock::new(policy),
            writer: Arc::new(Mutex::new(Writer {
                clock: ClockGuard {
                    high_wall_ms: wall_ms()?,
                    high_mono_ms: opened_mono_ms,
                },
                published: None,
            })),
            limits,
        };
        let (cache, status) = persistence.restore(sieve)?;
        Ok((persistence, cache, status))
    }

    fn restore(&self, sieve: bool) -> io::Result<(AnswerCache, PersistentCacheRestore)> {
        let empty_cache = || {
            if sieve {
                ScopedCache::with_sieve(self.limits)
            } else {
                ScopedCache::new(self.limits)
            }
        };
        let mut cache = empty_cache();
        let metadata = match fs::symlink_metadata(&self.path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok((cache, PersistentCacheRestore::Missing));
            }
            Err(error) => return Err(error),
        };
        if !metadata.file_type().is_file() {
            return Ok((
                cache,
                PersistentCacheRestore::Rejected("not a regular file"),
            ));
        }
        #[cfg(unix)]
        if metadata.permissions().mode() & 0o077 != 0 {
            return Ok((
                cache,
                PersistentCacheRestore::Rejected("file permissions are not private"),
            ));
        }
        let mut file = File::open(&self.path)?;
        let mut data = Vec::new();
        Read::take(&mut file, (MAX_SNAPSHOT_BYTES + 1) as u64).read_to_end(&mut data)?;
        if data.len() > MAX_SNAPSHOT_BYTES {
            return Ok((
                cache,
                PersistentCacheRestore::Rejected("snapshot exceeds size limit"),
            ));
        }
        if data.len() < MAGIC.len() + 32 + 8 + 4 + 32 {
            return Ok((
                cache,
                PersistentCacheRestore::Rejected("invalid snapshot header"),
            ));
        }
        let version = if &data[..MAGIC.len()] == MAGIC_V1 {
            1
        } else if &data[..MAGIC.len()] == MAGIC {
            2
        } else {
            return Ok((
                cache,
                PersistentCacheRestore::Rejected("invalid snapshot header"),
            ));
        };
        let payload_len = data.len() - 32;
        let checksum: [u8; 32] = Sha256::digest(&data[..payload_len]).into();
        if checksum != data[payload_len..] {
            return Ok((
                cache,
                PersistentCacheRestore::Rejected("snapshot checksum mismatch"),
            ));
        }
        let current_policy = *self
            .policy
            .read()
            .map_err(|_| io::Error::other("cache policy lock poisoned"))?;
        if data[MAGIC.len()..MAGIC.len() + 32] != current_policy {
            return Ok((cache, PersistentCacheRestore::PolicyMismatch));
        }
        let saved_wall_ms = u64::from_be_bytes(
            data[MAGIC.len() + 32..MAGIC.len() + 40]
                .try_into()
                .expect("fixed header slice"),
        );
        let now_wall_ms = wall_ms()?;
        let Some(elapsed_wall_ms) = now_wall_ms.checked_sub(saved_wall_ms) else {
            return Ok((
                cache,
                PersistentCacheRestore::Rejected("wall clock moved backwards"),
            ));
        };
        let record_count = u32::from_be_bytes(
            data[MAGIC.len() + 40..MAGIC.len() + 44]
                .try_into()
                .expect("fixed header slice"),
        ) as usize;
        if record_count > MAX_RECORDS || record_count > self.limits.entries.get() {
            return Ok((
                cache,
                PersistentCacheRestore::Rejected("record count exceeds cache limit"),
            ));
        }
        let mut reader = Reader::new(&data[MAGIC.len() + 44..payload_len]);
        let mut restored = 0;
        let mut identities = HashSet::with_capacity(record_count);
        for _ in 0..record_count {
            let record = match decode_record(&mut reader, version) {
                Ok(record) => record,
                Err(reason) => {
                    return Ok((empty_cache(), PersistentCacheRestore::Rejected(reason)));
                }
            };
            if !validate_record(&record) {
                return Ok((
                    empty_cache(),
                    PersistentCacheRestore::Rejected("invalid cache record"),
                ));
            }
            let use_as = match record.use_as {
                ScopeUse::Covering => 0,
                ScopeUse::ExactSource(source) => u16::from(source) + 1,
            };
            if !identities.insert((record.key.clone(), record.network, use_as)) {
                return Ok((
                    empty_cache(),
                    PersistentCacheRestore::Rejected("duplicate cache scope"),
                ));
            }
            let Some(remaining_ms) = record.remaining_ms.checked_sub(elapsed_wall_ms) else {
                continue;
            };
            if remaining_ms == 0 {
                continue;
            }
            let Ok(query_bytes) = record.answer.upstream_query.encode_internal() else {
                return Ok((
                    empty_cache(),
                    PersistentCacheRestore::Rejected("invalid cached query"),
                ));
            };
            let Ok(response_bytes) = record.answer.response.encode_internal() else {
                return Ok((
                    empty_cache(),
                    PersistentCacheRestore::Rejected("invalid cached response"),
                ));
            };
            let charge = retained_charge(&record.key, query_bytes.len(), response_bytes.len());
            let expires_at = remaining_ms;
            let answer = Arc::new(CachedReply {
                upstream_query: record.answer.upstream_query,
                response: record.answer.response,
                stored_at_ms: 0,
                age_at_store_ms: record.age_ms.saturating_add(elapsed_wall_ms),
            });
            if !cache.insert_with_stale(
                record.key,
                record.network.network(),
                record.source,
                record.max_source,
                record.upstream_ecs,
                expires_at,
                expires_at,
                charge,
                answer,
            ) {
                return Ok((
                    empty_cache(),
                    PersistentCacheRestore::Rejected("restored cache exceeds configured limits"),
                ));
            }
            restored += 1;
        }
        if !reader.is_empty() {
            return Ok((
                empty_cache(),
                PersistentCacheRestore::Rejected("trailing snapshot data"),
            ));
        }
        Ok((cache, PersistentCacheRestore::Restored(restored)))
    }

    /// Copy the entries and their version under the same cache lock. The
    /// caller can then release that lock before encoding or writing the file.
    fn capture(
        &self,
        writer: &mut Writer,
        cache: &AnswerCache,
        now_ms: u64,
        mode: SaveMode,
    ) -> io::Result<Option<Snapshot>> {
        let saved_wall_ms = wall_ms()?;
        writer.clock.observe(now_ms, saved_wall_ms)?;
        let policy = *self
            .policy
            .read()
            .map_err(|_| io::Error::other("cache policy lock poisoned"))?;
        let version = cache.snapshot_version(now_ms);
        if mode == SaveMode::IfChanged && writer.published == Some((version, policy)) {
            return Ok(None);
        }
        Ok(Some(Snapshot {
            entries: cache.snapshot(now_ms),
            version,
            policy,
            now_ms,
            saved_wall_ms,
        }))
    }

    async fn publish(
        self: &Arc<Self>,
        mut writer: OwnedMutexGuard<Writer>,
        snapshot: Option<Snapshot>,
    ) -> io::Result<bool> {
        let Some(snapshot) = snapshot else {
            return Ok(false);
        };
        let persistence = Arc::clone(self);
        // Serialize capture through rename even if the caller is cancelled.
        // Only acknowledge the state copied under the cache lock.
        tokio::task::spawn_blocking(move || {
            writer.published = None;
            persistence.write_snapshot(&snapshot)?;
            writer.published = Some((snapshot.version, snapshot.policy));
            Ok(true)
        })
        .await
        .map_err(io::Error::other)?
    }

    fn write_snapshot(&self, snapshot: &Snapshot) -> io::Result<()> {
        let entries = &snapshot.entries;
        if entries.len() > MAX_RECORDS || entries.len() > self.limits.entries.get() {
            return Err(invalid_data("snapshot record count exceeds cache limit"));
        }
        let mut records = Vec::with_capacity(entries.len());
        for entry in entries {
            records.push(encode_record(entry, snapshot.now_ms)?);
        }
        records.sort_unstable();
        let mut data = Vec::new();
        data.extend_from_slice(MAGIC);
        data.extend_from_slice(&snapshot.policy);
        data.extend_from_slice(&snapshot.saved_wall_ms.to_be_bytes());
        data.extend_from_slice(
            &u32::try_from(records.len())
                .map_err(|_| invalid_data("too many snapshot records"))?
                .to_be_bytes(),
        );
        for record in records {
            data.extend_from_slice(&record);
            if data.len() > MAX_SNAPSHOT_BYTES - 32 {
                return Err(invalid_data("snapshot exceeds size limit"));
            }
        }
        let checksum: [u8; 32] = Sha256::digest(&data).into();
        data.extend_from_slice(&checksum);
        atomic_write(&self.path, &data)
    }

    pub(crate) fn set_policy(&self, policy: [u8; 32]) -> io::Result<()> {
        *self
            .policy
            .write()
            .map_err(|_| io::Error::other("cache policy lock poisoned"))? = policy;
        Ok(())
    }
}

struct ClockGuard {
    high_wall_ms: u64,
    high_mono_ms: u64,
}

impl ClockGuard {
    fn observe(&mut self, mono_ms: u64, wall_ms: u64) -> io::Result<()> {
        let expected_wall = self
            .high_wall_ms
            .saturating_add(mono_ms.saturating_sub(self.high_mono_ms));
        if wall_ms.saturating_add(CLOCK_DRIFT_TOLERANCE_MS) < expected_wall {
            return Err(invalid_data(
                "wall clock moved backwards during daemon lifetime",
            ));
        }
        self.high_wall_ms = wall_ms.max(expected_wall);
        self.high_mono_ms = mono_ms;
        Ok(())
    }
}

struct Record {
    key: CacheKey<QuestionKey>,
    network: ipnet::IpNet,
    use_as: ScopeUse,
    source: u8,
    max_source: u8,
    upstream_ecs: UpstreamEcsScope,
    remaining_ms: u64,
    age_ms: u64,
    answer: CachedReply,
}

fn encode_record(
    entry: &CacheSnapshotEntry<QuestionKey, Arc<CachedReply>>,
    now_ms: u64,
) -> io::Result<Vec<u8>> {
    let remaining_ms = entry.expires_at.saturating_sub(now_ms);
    if remaining_ms == 0 {
        return Err(invalid_data("expired cache entry"));
    }
    let mut bytes = Vec::new();
    let namespace = entry.key.namespace;
    for field in [
        namespace.policy_view,
        namespace.route,
        namespace.route_generation,
        namespace.validation_policy,
        namespace.validation_generation,
        namespace.policy_generation,
    ] {
        bytes.extend_from_slice(&field.to_be_bytes());
    }
    put_string(&mut bytes, &entry.key.question.name)?;
    bytes.extend_from_slice(&entry.key.question.class.to_be_bytes());
    bytes.extend_from_slice(&entry.key.question.kind.to_be_bytes());
    put_socket(&mut bytes, entry.key.question.peer);
    bytes.push(protocol_byte(entry.key.question.protocol));
    put_tls_key(&mut bytes, entry.key.question.tls.as_ref())?;
    match &entry.key.question.route {
        Some(route) => {
            bytes.push(1);
            encode_multi_flight_key(&mut bytes, route)?;
        }
        None => bytes.push(0),
    }
    put_ip(&mut bytes, entry.network.network());
    bytes.push(entry.network.prefix_len());
    bytes.push(match entry.use_as {
        ScopeUse::Covering => 0,
        ScopeUse::ExactSource(_) => 1,
    });
    bytes.push(entry.source);
    bytes.push(entry.max_source);
    match entry.upstream_ecs {
        UpstreamEcsScope::Absent => bytes.extend_from_slice(&[0, 0]),
        UpstreamEcsScope::Reported(scope) => bytes.extend_from_slice(&[1, scope]),
    }
    bytes.extend_from_slice(&remaining_ms.to_be_bytes());
    let age_ms = entry.answer.age_at(now_ms);
    bytes.extend_from_slice(&age_ms.to_be_bytes());
    let query = entry
        .answer
        .upstream_query
        .encode_internal()
        .map_err(|_| invalid_data("cannot encode cached query"))?;
    let response = entry
        .answer
        .response
        .encode_internal()
        .map_err(|_| invalid_data("cannot encode cached response"))?;
    put_blob(&mut bytes, &query)?;
    put_blob(&mut bytes, &response)?;
    Ok(bytes)
}

impl CachedReply {
    fn age_at(&self, now_ms: u64) -> u64 {
        self.age_at_store_ms
            .saturating_add(now_ms.saturating_sub(self.stored_at_ms))
    }
}

fn decode_record(reader: &mut Reader<'_>, version: u8) -> Result<Record, &'static str> {
    let namespace = Namespace {
        policy_view: reader.u64()?,
        route: reader.u64()?,
        route_generation: reader.u64()?,
        validation_policy: reader.u64()?,
        validation_generation: reader.u64()?,
        policy_generation: reader.u64()?,
    };
    let name = reader.string()?;
    let class = reader.u16()?;
    let kind = reader.u16()?;
    let peer = reader.socket_addr()?;
    if crate::validate_peer(peer).is_err() {
        return Err("invalid cache peer address");
    }
    let protocol = match reader.u8()? {
        0 => PeerProtocol::Udp,
        1 => PeerProtocol::Tcp,
        2 => PeerProtocol::Tls,
        3 => PeerProtocol::Https,
        4 => PeerProtocol::Quic,
        _ => return Err("invalid peer protocol"),
    };
    let tls = decode_tls_key(reader)?;
    let route = if version >= 2 {
        match reader.u8()? {
            0 => None,
            1 => Some(Arc::new(decode_multi_flight_key(reader)?)),
            _ => return Err("invalid route marker"),
        }
    } else {
        None
    };
    let address = reader.ip_addr()?;
    let prefix = reader.u8()?;
    let network = ipnet::IpNet::new(address, prefix).map_err(|_| "invalid cache network")?;
    if network.network() != address {
        return Err("non-canonical cache network");
    }
    let use_as = match reader.u8()? {
        0 => ScopeUse::Covering,
        1 => ScopeUse::ExactSource(reader.peek_u8().ok_or("short cache source")?),
        _ => return Err("invalid cache scope use"),
    };
    let source = reader.u8()?;
    let max_source = reader.u8()?;
    if let ScopeUse::ExactSource(exact) = use_as
        && exact != source
    {
        return Err("cache source does not match exact scope");
    }
    let upstream_ecs = match (reader.u8()?, reader.u8()?) {
        (0, 0) => UpstreamEcsScope::Absent,
        (1, scope) => UpstreamEcsScope::Reported(scope),
        _ => return Err("invalid upstream ECS scope"),
    };
    let remaining_ms = reader.u64()?;
    let age_ms = reader.u64()?;
    let upstream_query = Datagram::decode(reader.blob()?).map_err(|_| "invalid cached query")?;
    let response = Datagram::decode(reader.blob()?).map_err(|_| "invalid cached response")?;
    Ok(Record {
        key: CacheKey {
            question: QuestionKey {
                name,
                class,
                kind,
                peer,
                protocol,
                tls,
                route,
            },
            namespace,
        },
        network,
        use_as,
        source,
        max_source,
        upstream_ecs,
        remaining_ms,
        age_ms,
        answer: CachedReply {
            upstream_query,
            response,
            stored_at_ms: 0,
            age_at_store_ms: age_ms,
        },
    })
}

fn validate_record(record: &Record) -> bool {
    let family_bits = if record.network.addr().is_ipv4() {
        32
    } else {
        128
    };
    if record.source > record.max_source || record.max_source > family_bits {
        return false;
    }
    let encrypted = matches!(
        record.key.question.protocol,
        PeerProtocol::Tls | PeerProtocol::Https | PeerProtocol::Quic
    );
    if encrypted != record.key.question.tls.is_some()
        || matches!(record.key.question.protocol, PeerProtocol::Https)
            != record
                .key
                .question
                .tls
                .as_ref()
                .is_some_and(|tls| tls.uri.is_some())
    {
        return false;
    }
    if let Some(route) = &record.key.question.route
        && !validate_multi_flight_key(route, &record.key)
    {
        return false;
    }
    let expected_scope = match record.upstream_ecs {
        UpstreamEcsScope::Absent => {
            if record.network.prefix_len() != 0 || record.use_as != ScopeUse::Covering {
                return false;
            }
            None
        }
        UpstreamEcsScope::Reported(scope) => {
            let Some(classified) =
                classify_stored_scope(record.source, scope, record.max_source, family_bits)
            else {
                return false;
            };
            if classified.storage_prefix != record.network.prefix_len()
                || classified.use_as != record.use_as
            {
                return false;
            }
            Some(scope)
        }
    };
    let query = &record.answer.upstream_query;
    let Some((name, class, kind)) = query.single_question() else {
        return false;
    };
    let Ok(query_ecs) = query.request_ecs() else {
        return false;
    };
    if record.source != query_ecs.map_or(0, |ecs| ecs.source_prefix)
        || query_ecs.is_some_and(|ecs| ecs.address.is_ipv4() != record.network.addr().is_ipv4())
        || !query.is_request()
        || !query.is_standard_query()
        || !query.recursion_desired()
        || query.is_signed()
        || name.to_lowercase().to_ascii() != record.key.question.name
        || u16::from(class) != record.key.question.class
        || u16::from(kind) != record.key.question.kind
    {
        return false;
    }
    let response = &record.answer.response;
    if !response.is_answer_to(query) || response.is_signed() {
        return false;
    }
    let Some(ttl) = response
        .cacheable_unsigned_address_ttl(query)
        .or_else(|| response.cacheable_unsigned_negative_address_ttl(query))
    else {
        return false;
    };
    if record.age_ms.saturating_add(record.remaining_ms) > u64::from(ttl).saturating_mul(1000) {
        return false;
    }
    match (expected_scope, query_ecs, response.ecs_option()) {
        (None, _, Ok(None)) => true,
        (Some(scope), Some(query), Ok(Some(response))) => {
            response.address == query.address
                && response.source_prefix == query.source_prefix
                && response.scope_prefix == scope
        }
        _ => false,
    }
}

fn retained_charge(key: &CacheKey<QuestionKey>, query: usize, response: usize) -> usize {
    query
        .saturating_add(response)
        .saturating_add(CachedReply::ENTRY_BYTES)
        .saturating_add(std::mem::size_of::<CacheKey<QuestionKey>>())
        .saturating_add(key.question.name.len())
        .saturating_add(key.question.tls.as_ref().map_or(0, TlsKey::dynamic_bytes))
        .saturating_add(
            key.question
                .route
                .as_ref()
                .map_or(0, |route| route.retained_bytes()),
        )
}

fn put_tls_key(out: &mut Vec<u8>, tls: Option<&TlsKey>) -> io::Result<()> {
    match tls {
        Some(tls) => {
            out.push(1);
            put_string(out, &tls.name)?;
            out.extend_from_slice(&tls.trust_digest);
            match &tls.uri {
                Some(uri) => {
                    out.push(1);
                    put_string(out, uri)?;
                }
                None => out.push(0),
            }
        }
        None => out.push(0),
    }
    Ok(())
}

fn decode_tls_key(reader: &mut Reader<'_>) -> Result<Option<TlsKey>, &'static str> {
    match reader.u8()? {
        0 => Ok(None),
        1 => {
            let name = reader.string()?;
            let trust_digest = reader.array32()?;
            let uri = match reader.u8()? {
                0 => None,
                1 => Some(reader.string()?),
                _ => return Err("invalid TLS URI marker"),
            };
            Ok(Some(TlsKey {
                name,
                trust_digest,
                uri,
            }))
        }
        _ => Err("invalid TLS marker"),
    }
}

fn encode_multi_flight_key(out: &mut Vec<u8>, route: &MultiFlightKey) -> io::Result<()> {
    let count = u8::try_from(route.targets.len())
        .map_err(|_| invalid_data("multi-peer route exceeds target limit"))?;
    if route.targets.is_empty() || usize::from(count) > MAX_MULTI_TARGETS {
        return Err(invalid_data("multi-peer route exceeds target limit"));
    }
    if route.query.len() > u16::MAX as usize {
        return Err(invalid_data("multi-peer query exceeds DNS wire limit"));
    }
    out.push(count);
    for target in &route.targets {
        for field in [
            target.namespace.policy_view,
            target.namespace.route,
            target.namespace.route_generation,
            target.namespace.validation_policy,
            target.namespace.validation_generation,
            target.namespace.policy_generation,
        ] {
            out.extend_from_slice(&field.to_be_bytes());
        }
        put_socket(out, target.peer);
        out.push(protocol_byte(target.protocol));
        put_tls_key(out, target.tls.as_ref())?;
    }
    put_blob(out, &route.query)
}

fn decode_multi_flight_key(reader: &mut Reader<'_>) -> Result<MultiFlightKey, &'static str> {
    let count = usize::from(reader.u8()?);
    if count == 0 || count > MAX_MULTI_TARGETS {
        return Err("invalid multi-peer target count");
    }
    let mut targets = Vec::with_capacity(count);
    for _ in 0..count {
        let namespace = Namespace {
            policy_view: reader.u64()?,
            route: reader.u64()?,
            route_generation: reader.u64()?,
            validation_policy: reader.u64()?,
            validation_generation: reader.u64()?,
            policy_generation: reader.u64()?,
        };
        let peer = reader.socket_addr()?;
        if crate::validate_peer(peer).is_err() {
            return Err("invalid multi-peer address");
        }
        let protocol = match reader.u8()? {
            0 => PeerProtocol::Udp,
            1 => PeerProtocol::Tcp,
            2 => PeerProtocol::Tls,
            3 => PeerProtocol::Https,
            4 => PeerProtocol::Quic,
            _ => return Err("invalid multi-peer protocol"),
        };
        let tls = decode_tls_key(reader)?;
        let encrypted = matches!(
            protocol,
            PeerProtocol::Tls | PeerProtocol::Https | PeerProtocol::Quic
        );
        if encrypted != tls.is_some()
            || matches!(protocol, PeerProtocol::Https)
                != tls.as_ref().is_some_and(|tls| tls.uri.is_some())
        {
            return Err("invalid multi-peer TLS identity");
        }
        targets.push(MultiTargetKey {
            namespace,
            peer,
            protocol,
            tls,
        });
    }
    let query = reader.blob()?;
    if query.len() > u16::MAX as usize {
        return Err("multi-peer query exceeds DNS wire limit");
    }
    let query = query.to_vec();
    Ok(MultiFlightKey { targets, query })
}

fn validate_multi_flight_key(route: &MultiFlightKey, key: &CacheKey<QuestionKey>) -> bool {
    let Some(first) = route.targets.first() else {
        return false;
    };
    if route.targets.len() > MAX_MULTI_TARGETS
        || first.namespace != key.namespace
        || first.peer != key.question.peer
        || first.protocol != key.question.protocol
        || first.tls != key.question.tls
    {
        return false;
    }
    let Ok(query) = Datagram::decode(&route.query) else {
        return false;
    };
    let Some((name, class, kind)) = query.single_question() else {
        return false;
    };
    query.is_request()
        && query.is_standard_query()
        && query.recursion_desired()
        && query.eligible_unsigned_address_cache_query()
        && query.id() == 0
        && name.to_lowercase().to_ascii() == key.question.name
        && u16::from(class) == key.question.class
        && u16::from(kind) == key.question.kind
}

fn protocol_byte(protocol: PeerProtocol) -> u8 {
    match protocol {
        PeerProtocol::Udp => 0,
        PeerProtocol::Tcp => 1,
        PeerProtocol::Tls => 2,
        PeerProtocol::Https => 3,
        PeerProtocol::Quic => 4,
    }
}

fn put_string(out: &mut Vec<u8>, value: &str) -> io::Result<()> {
    let bytes = value.as_bytes();
    let len =
        u16::try_from(bytes.len()).map_err(|_| invalid_data("snapshot string is too long"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn put_blob(out: &mut Vec<u8>, value: &[u8]) -> io::Result<()> {
    let len = u32::try_from(value.len()).map_err(|_| invalid_data("snapshot blob is too long"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value);
    Ok(())
}

fn put_ip(out: &mut Vec<u8>, address: IpAddr) {
    match address {
        IpAddr::V4(address) => {
            out.push(4);
            out.extend_from_slice(&address.octets());
        }
        IpAddr::V6(address) => {
            out.push(6);
            out.extend_from_slice(&address.octets());
        }
    }
}

fn put_socket(out: &mut Vec<u8>, address: SocketAddr) {
    put_ip(out, address.ip());
    out.extend_from_slice(&address.port().to_be_bytes());
    if let SocketAddr::V6(address) = address {
        out.extend_from_slice(&address.flowinfo().to_be_bytes());
        out.extend_from_slice(&address.scope_id().to_be_bytes());
    }
}

struct Reader<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], &'static str> {
        let end = self
            .position
            .checked_add(len)
            .ok_or("snapshot length overflow")?;
        let bytes = self
            .data
            .get(self.position..end)
            .ok_or("truncated snapshot")?;
        self.position = end;
        Ok(bytes)
    }

    fn u8(&mut self) -> Result<u8, &'static str> {
        Ok(self.take(1)?[0])
    }

    fn peek_u8(&self) -> Option<u8> {
        self.data.get(self.position).copied()
    }

    fn u16(&mut self) -> Result<u16, &'static str> {
        Ok(u16::from_be_bytes(
            self.take(2)?.try_into().expect("fixed slice"),
        ))
    }

    fn u32(&mut self) -> Result<u32, &'static str> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().expect("fixed slice"),
        ))
    }

    fn u64(&mut self) -> Result<u64, &'static str> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().expect("fixed slice"),
        ))
    }

    fn array32(&mut self) -> Result<[u8; 32], &'static str> {
        Ok(self.take(32)?.try_into().expect("fixed slice"))
    }

    fn string(&mut self) -> Result<String, &'static str> {
        let len = usize::from(self.u16()?);
        String::from_utf8(self.take(len)?.to_vec()).map_err(|_| "snapshot string is not UTF-8")
    }

    fn blob(&mut self) -> Result<&'a [u8], &'static str> {
        let len = usize::try_from(self.u32()?).map_err(|_| "snapshot blob length overflow")?;
        self.take(len)
    }

    fn ip_addr(&mut self) -> Result<IpAddr, &'static str> {
        match self.u8()? {
            4 => Ok(IpAddr::V4(Ipv4Addr::from(
                <[u8; 4]>::try_from(self.take(4)?).expect("fixed slice"),
            ))),
            6 => Ok(IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(self.take(16)?).expect("fixed slice"),
            ))),
            _ => Err("invalid IP family"),
        }
    }

    fn socket_addr(&mut self) -> Result<SocketAddr, &'static str> {
        let ip = self.ip_addr()?;
        let port = self.u16()?;
        match ip {
            IpAddr::V4(address) => Ok(SocketAddr::new(IpAddr::V4(address), port)),
            IpAddr::V6(address) => Ok(SocketAddr::V6(SocketAddrV6::new(
                address,
                port,
                self.u32()?,
                self.u32()?,
            ))),
        }
    }

    fn is_empty(&self) -> bool {
        self.position == self.data.len()
    }
}

fn wall_ms() -> io::Result<u64> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| invalid_data("system clock predates Unix epoch"))?;
    u64::try_from(duration.as_millis()).map_err(|_| invalid_data("wall clock overflow"))
}

fn atomic_write(path: &Path, data: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if !parent.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "cache snapshot directory does not exist",
        ));
    }
    let name = path
        .file_name()
        .ok_or_else(|| invalid_data("cache snapshot path has no file name"))?;
    let (temporary, mut file) = loop {
        let sequence = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let temporary = parent.join(format!(
            ".{}.{}.{}.tmp",
            name.to_string_lossy(),
            std::process::id(),
            sequence
        ));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        match options.open(&temporary) {
            Ok(file) => break (temporary, file),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    };
    let result = (|| {
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path)?;
        File::open(parent)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clock_guard_rejects_runtime_rollback_and_tracks_forward_steps() {
        let mut clock = ClockGuard {
            high_wall_ms: 10_000,
            high_mono_ms: 500,
        };
        assert!(clock.observe(1_500, 11_000).is_ok());
        assert!(clock.observe(2_500, 12_500).is_ok());
        assert_eq!(clock.high_wall_ms, 12_500);
        assert!(clock.observe(3_500, 13_399).is_err());
        assert_eq!(clock.high_wall_ms, 12_500);
        assert!(clock.observe(3_500, 13_500).is_ok());
    }
}
