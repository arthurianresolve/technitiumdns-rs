use super::*;
use ed25519_dalek::{Signer, SigningKey};
use hickory_proto::rr::{RData, Record, rdata::TXT};
use std::{
    collections::{HashMap, VecDeque},
    io::{self, Write},
    sync::{
        Arc, Mutex, MutexGuard, Weak,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};
use zeroize::Zeroizing;

const SHARED_KEY_CAPACITY: usize = 512;
const REPLAY_NONCE_CAPACITY: usize = 8192;

/// Offline issuance. Each bundle entry is a signed certificate followed by
/// the corresponding raw resolver secret. Never install the signing seed.
pub fn issue(seed: &[u8; 32], serial: u32, start: u32, end: u32) -> io::Result<Zeroizing<Vec<u8>>> {
    if end.saturating_sub(start) > 86_400 {
        return Err(invalid());
    }
    let signer = SigningKey::from_bytes(seed);
    let secret = Zeroizing::new(random::<32>()?);
    let public = public_key(&secret);
    let mut out = Zeroizing::new(Vec::with_capacity(156));
    out.extend(b"DNSC\0\x02\0\0");
    out.resize(72, 0);
    out.extend(public.as_bytes());
    out.extend(&public.as_bytes()[..8]);
    for n in [serial, start, end] {
        out.extend(n.to_be_bytes())
    }
    let sig = signer.sign(&out[72..]);
    out[8..72].copy_from_slice(&sig.to_bytes());
    Certificate::read(&out, &signer.verifying_key())?;
    out.extend(&secret[..]);
    Ok(out)
}
struct Entry {
    cert: Certificate,
    raw: [u8; 124],
    secret: Zeroizing<[u8; 32]>,
    resources: Arc<ResourceCounters>,
}
impl Entry {
    fn new(
        cert: Certificate,
        raw: [u8; 124],
        secret: Zeroizing<[u8; 32]>,
        resources: Arc<ResourceCounters>,
    ) -> Self {
        resources
            .certificate_entries
            .fetch_add(1, Ordering::Relaxed);
        resources
            .certificate_payload_bytes
            .fetch_add(certificate_entry_payload_bytes(), Ordering::Relaxed);
        Self {
            cert,
            raw,
            secret,
            resources,
        }
    }
}
impl Drop for Entry {
    fn drop(&mut self) {
        self.resources
            .certificate_entries
            .fetch_sub(1, Ordering::Relaxed);
        self.resources
            .certificate_payload_bytes
            .fetch_sub(certificate_entry_payload_bytes(), Ordering::Relaxed);
    }
}

fn certificate_entry_payload_bytes() -> usize {
    std::mem::size_of::<Entry>()
}

/// A shared cipher object remains resident while a cached key or an active
/// reply holds it, including after cache eviction or certificate rotation.
struct SharedKey {
    cipher: Shared,
    resources: Arc<ResourceCounters>,
}
impl SharedKey {
    fn new(cipher: Shared, resources: Arc<ResourceCounters>) -> Arc<Self> {
        resources
            .shared_key_payload_bytes
            .fetch_add(std::mem::size_of::<SharedKey>(), Ordering::Relaxed);
        Arc::new(Self { cipher, resources })
    }

    fn open(&self, nonce: &[u8; 24], packet: &[u8]) -> io::Result<Vec<u8>> {
        self.cipher.open(nonce, packet)
    }

    fn seal(&self, nonce: &[u8; 24], plain: &[u8], len: usize) -> io::Result<Vec<u8>> {
        self.cipher.seal(nonce, plain, len)
    }
}
impl Drop for SharedKey {
    fn drop(&mut self) {
        self.resources
            .shared_key_payload_bytes
            .fetch_sub(std::mem::size_of::<SharedKey>(), Ordering::Relaxed);
    }
}
type Peer = ([u8; 32], [u8; 32], u16);
type Seen = (Peer, [u8; 12]);
struct State {
    keys: HashMap<Peer, Arc<SharedKey>>,
    order: VecDeque<Peer>,
    seen: std::collections::HashSet<Seen>,
    recent: VecDeque<Seen>,
    resources: Arc<ResourceCounters>,
}
impl State {
    fn new(resources: Arc<ResourceCounters>) -> Self {
        Self {
            keys: HashMap::new(),
            order: VecDeque::new(),
            seen: std::collections::HashSet::new(),
            recent: VecDeque::new(),
            resources,
        }
    }

    fn admit(&mut self, peer: Peer, shared: Arc<SharedKey>, nonce: [u8; 12]) -> io::Result<()> {
        let id = (peer, nonce);
        if !self.seen.insert(id) {
            return Err(invalid());
        }
        self.recent.push_back(id);
        if self.recent.len() > REPLAY_NONCE_CAPACITY
            && let Some(old) = self.recent.pop_front()
        {
            self.seen.remove(&old);
        }
        if self.keys.insert(peer, shared).is_none() {
            self.order.push_back(peer);
            if self.order.len() > SHARED_KEY_CAPACITY
                && let Some(old) = self.order.pop_front()
            {
                self.keys.remove(&old);
            }
        }
        self.resources
            .shared_key_entries
            .store(self.keys.len(), Ordering::Relaxed);
        self.resources
            .replay_nonce_entries
            .store(self.seen.len(), Ordering::Relaxed);
        Ok(())
    }
}
impl Drop for State {
    fn drop(&mut self) {
        self.resources
            .shared_key_entries
            .store(0, Ordering::Relaxed);
        self.resources
            .replay_nonce_entries
            .store(0, Ordering::Relaxed);
        self.resources
            .state_poisoned
            .store(false, Ordering::Relaxed);
    }
}
#[derive(Default)]
struct ResourceCounters {
    state_poisoned: AtomicBool,
    active_replies: AtomicUsize,
    certificate_entries: AtomicUsize,
    certificate_payload_bytes: AtomicUsize,
    shared_key_entries: AtomicUsize,
    shared_key_payload_bytes: AtomicUsize,
    replay_nonce_entries: AtomicUsize,
}

pub struct Server {
    stamp: Stamp,
    entries: Vec<Arc<Entry>>,
    state: Arc<Mutex<State>>,
    resources: Arc<ResourceCounters>,
}
pub enum Request {
    Certificate(Vec<u8>),
    Query(Vec<u8>, Box<Reply>),
}
pub struct Reply {
    shared: Arc<SharedKey>,
    nonce: [u8; 24],
    budget: usize,
    question: Message,
    resources: Arc<ResourceCounters>,
}

/// A read-only view of bounded DNSCrypt counts that does not retain key state.
#[derive(Clone)]
pub struct ResourceMonitor {
    state: Weak<Mutex<State>>,
    counters: Arc<ResourceCounters>,
}

/// Best-effort DNSCrypt state counts and logical payload bytes.
///
/// Payload totals exclude allocator metadata, spare collection capacity, and
/// per-allocation `Arc` headers. They do not include decrypted request or
/// response buffers. The socket count is scoped to this server component;
/// DNS listener sockets are owned by the daemon transport layer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResourceSnapshot {
    /// Decrypted requests whose response encryption has not completed or dropped.
    pub active_replies: usize,
    /// Loaded certificate entries retained by live server configurations.
    pub certificate_entries: usize,
    /// Inline certificate, raw-record, secret, and counter-handle entry bytes.
    pub certificate_entry_payload_bytes: usize,
    /// Cached shared-key entries, capped at 512.
    pub shared_key_entries: usize,
    /// Shared-key and cache-index payload bytes retained by the cache or replies.
    pub shared_key_payload_bytes: usize,
    /// Replay-protected client nonce entries, capped at 8192.
    pub replay_nonce_entries: usize,
    /// Nonce payload bytes in the replay set and its FIFO order index.
    pub replay_nonce_payload_bytes: usize,
    /// DNSCrypt server objects do not own listener sockets.
    pub dnscrypt_socket_owners: usize,
}

impl ResourceMonitor {
    /// Return lock-free best-effort counts; the fields are sampled independently.
    pub fn snapshot(&self) -> Option<ResourceSnapshot> {
        if self.counters.state_poisoned.load(Ordering::Relaxed)
            || self
                .state
                .upgrade()
                .is_some_and(|state| state.is_poisoned())
        {
            return None;
        }
        let shared_key_entries = self.counters.shared_key_entries.load(Ordering::Relaxed);
        let replay_nonce_entries = self.counters.replay_nonce_entries.load(Ordering::Relaxed);
        Some(ResourceSnapshot {
            active_replies: self.counters.active_replies.load(Ordering::Relaxed),
            certificate_entries: self.counters.certificate_entries.load(Ordering::Relaxed),
            certificate_entry_payload_bytes: self
                .counters
                .certificate_payload_bytes
                .load(Ordering::Relaxed),
            shared_key_entries,
            shared_key_payload_bytes: self
                .counters
                .shared_key_payload_bytes
                .load(Ordering::Relaxed)
                .saturating_add(shared_key_entries.saturating_mul(
                    2 * std::mem::size_of::<Peer>() + std::mem::size_of::<Arc<SharedKey>>(),
                )),
            replay_nonce_entries,
            replay_nonce_payload_bytes: replay_nonce_entries
                .saturating_mul(2 * std::mem::size_of::<Seen>()),
            dnscrypt_socket_owners: 0,
        })
    }

    /// Write independently sampled counts, or report a poisoned state as unavailable.
    pub fn write(&self, out: &mut impl Write) -> io::Result<()> {
        if let Some(sample) = self.snapshot() {
            writeln!(
                out,
                "dnscrypt_state_ownership version=2 sampling=atomic_best_effort active_replies={} certificate_entries={} certificate_entry_payload_bytes={} shared_key_entries={} shared_key_capacity={} shared_key_payload_bytes={} replay_nonce_entries={} replay_nonce_capacity={} replay_nonce_payload_bytes={} dnscrypt_socket_owners={}",
                sample.active_replies,
                sample.certificate_entries,
                sample.certificate_entry_payload_bytes,
                sample.shared_key_entries,
                SHARED_KEY_CAPACITY,
                sample.shared_key_payload_bytes,
                sample.replay_nonce_entries,
                REPLAY_NONCE_CAPACITY,
                sample.replay_nonce_payload_bytes,
                sample.dnscrypt_socket_owners,
            )
        } else {
            writeln!(
                out,
                "dnscrypt_state_ownership unavailable=true reason=poisoned"
            )
        }
    }
}
impl Server {
    /// Preload a bounded schedule. Advertise the highest valid serial per
    /// suite and keep older keys available until their signed expiry.
    pub fn new(stamp: Stamp, bundle: &[u8]) -> io::Result<Self> {
        let resources = Arc::new(ResourceCounters::default());
        let state = Arc::new(Mutex::new(State::new(resources.clone())));
        Self::new_with_resources(stamp, bundle, resources, state)
    }

    fn new_with_resources(
        stamp: Stamp,
        bundle: &[u8],
        resources: Arc<ResourceCounters>,
        state: Arc<Mutex<State>>,
    ) -> io::Result<Self> {
        if !bundle.len().is_multiple_of(156) || bundle.len() > 156 * 8 {
            return Err(invalid());
        }
        let mut entries = Vec::<Arc<Entry>>::new();
        for record in bundle.as_chunks::<156>().0 {
            let raw: &[u8] = &record[..124];
            let cert = Certificate::read(raw, stamp.key())?;
            let secret = Zeroizing::new(<[u8; 32]>::try_from(&record[124..]).unwrap());
            if cert.magic[..7] == [0; 7]
                || cert.magic == *b"PQResume"
                || cert.end - cert.start > 86_400
                || *public_key(&secret).as_bytes() != cert.key
                || entries.iter().any(|e| {
                    e.cert.magic == cert.magic
                        || e.cert.key == cert.key
                        || (e.cert.suite, e.cert.serial) == (cert.suite, cert.serial)
                })
            {
                return Err(invalid());
            }
            entries.push(Arc::new(Entry::new(
                cert,
                raw.try_into().unwrap(),
                secret,
                resources.clone(),
            )));
        }
        let t = now()?;
        entries.retain(|e| e.cert.end >= t);
        if !entries.iter().any(|e| e.cert.valid(t)) {
            return Err(invalid());
        }
        Ok(Self {
            stamp,
            entries,
            state,
            resources,
        })
    }
    /// Keep replay history for overlapping keys across a successful rotation.
    pub fn replacement(&self, bundle: &[u8]) -> io::Result<Self> {
        let next = Self::new_with_resources(
            self.stamp.clone(),
            bundle,
            self.resources.clone(),
            self.state.clone(),
        )?;
        self.retain_keys(&next.entries)?;
        Ok(next)
    }
    /// Return a smaller snapshot only when an expired entry needs dropping.
    pub fn retire_expired(&self) -> io::Result<Option<Self>> {
        self.retire_at(now()?)
    }
    pub(crate) fn retire_at(&self, t: u32) -> io::Result<Option<Self>> {
        if self.entries.iter().all(|e| e.cert.end >= t) {
            return Ok(None);
        }
        let entries = self
            .entries
            .iter()
            .filter(|e| e.cert.end >= t)
            .cloned()
            .collect::<Vec<_>>();
        self.retain_keys(&entries)?;
        Ok(Some(Self {
            stamp: self.stamp.clone(),
            entries,
            state: self.state.clone(),
            resources: self.resources.clone(),
        }))
    }

    /// Observe bounded DNSCrypt key, replay and in-flight reply ownership.
    pub fn resource_monitor(&self) -> ResourceMonitor {
        ResourceMonitor {
            state: Arc::downgrade(&self.state),
            counters: self.resources.clone(),
        }
    }
    fn retain_keys(&self, entries: &[Arc<Entry>]) -> io::Result<()> {
        let mut state = self.lock_state()?;
        let keep = |peer: &Peer| {
            entries
                .iter()
                .any(|e| e.cert.key == peer.0 && e.cert.suite == peer.2)
        };
        state.keys.retain(|peer, _| keep(peer));
        state.order.retain(keep);
        self.resources
            .shared_key_entries
            .store(state.keys.len(), Ordering::Relaxed);
        Ok(())
    }

    fn lock_state(&self) -> io::Result<MutexGuard<'_, State>> {
        self.state.lock().map_err(|_| {
            self.resources.state_poisoned.store(true, Ordering::Relaxed);
            invalid()
        })
    }
    /// Public metadata only. Never export provider or resolver secrets.
    pub fn stamp(&self) -> String {
        self.stamp.encode()
    }
    pub fn schedule(&self) -> Vec<(u16, u32, u32, u32)> {
        self.entries
            .iter()
            .map(|e| (e.cert.suite, e.cert.serial, e.cert.start, e.cert.end))
            .collect()
    }
    pub fn latest_expiry(&self) -> u32 {
        self.entries
            .iter()
            .map(|e| e.cert.end)
            .max()
            .unwrap_or_default()
    }
    // dnscrypt-proxy 2.1.8 can encode its EDNS padding in a root record
    // with TYPE and CLASS zero. Only accept that exact trailer on a single
    // uncompressed provider TXT question. Never pass it to the dispatcher.
    fn legacy_discovery(&self, packet: &[u8]) -> io::Result<Message> {
        let mut expected = Message::new(0, MessageType::Query, OpCode::Query);
        expected.add_query(self.stamp.question());
        let question = wire(&expected)?;
        let (head, pad) = packet
            .split_at_checked(question.len())
            .ok_or_else(invalid)?;
        if head[4..12] != [0, 1, 0, 0, 0, 0, 0, 1]
            || !head[12..].eq_ignore_ascii_case(&question[12..])
            || pad.len() < 15
            || pad[..9] != [0; 9]
            || pad[9..11] != ((pad.len() - 11) as u16).to_be_bytes()
            || pad[11..13] != [0, 12]
            || pad[13..15] != ((pad.len() - 15) as u16).to_be_bytes()
            || pad[15..].iter().any(|&b| b != 0)
        {
            return Err(invalid());
        }
        let mut plain = head.to_vec();
        plain[11] = 0;
        parse(&plain, MessageType::Query)
    }
    fn discover(&self, packet: &[u8], time: u32) -> io::Result<Request> {
        let query = parse(packet, MessageType::Query).or_else(|_| self.legacy_discovery(packet))?;
        if query.queries[0] != self.stamp.question()
            || !query.answers.is_empty()
            || !query.authorities.is_empty()
        {
            return Err(invalid());
        }
        let mut m = Message::response(query.metadata.id, OpCode::Query);
        m.add_query(query.queries[0].clone());
        m.metadata.authoritative = true;
        m.metadata.recursion_available = true;
        m.metadata.recursion_desired = query.metadata.recursion_desired;
        for suite in [2, 1] {
            if let Some(e) = self
                .entries
                .iter()
                .filter(|e| e.cert.suite == suite && e.cert.valid(time))
                .max_by_key(|e| e.cert.serial)
            {
                let txt = TXT::try_new(std::iter::once(e.raw.as_slice())).map_err(|_| invalid())?;
                m.add_answer(Record::from_rdata(
                    self.stamp.question().name,
                    60.min(e.cert.end - time),
                    RData::TXT(txt),
                ));
            }
        }
        if m.answers.is_empty() {
            return Err(invalid());
        }
        Ok(Request::Certificate(wire(&m)?))
    }
    pub fn receive(&self, packet: &[u8], tcp: bool) -> io::Result<Request> {
        self.receive_at(packet, tcp, now()?)
    }
    pub(crate) fn receive_at(&self, packet: &[u8], tcp: bool, time: u32) -> io::Result<Request> {
        if !(12..=MAX).contains(&packet.len()) {
            return Err(invalid());
        }
        let Some(entry) = self
            .entries
            .iter()
            .find(|e| packet.starts_with(&e.cert.magic))
        else {
            return self.discover(packet, time);
        };
        if packet.len() < 81 || !entry.cert.valid(time) {
            return Err(invalid());
        }
        let peer = (
            entry.cert.key,
            packet[8..40].try_into().unwrap(),
            entry.cert.suite,
        );
        let mut nonce = [0; 24];
        nonce[..12].copy_from_slice(&packet[40..52]);
        let cached = self.lock_state()?.keys.get(&peer).cloned();
        let shared = match cached {
            Some(key) => key,
            None => SharedKey::new(
                Shared::new(entry.cert.suite, peer.1, &entry.secret)?,
                self.resources.clone(),
            ),
        };
        let plain = shared.open(&nonce, &packet[52..])?;
        let question = parse(&plain, MessageType::Query)?;
        self.lock_state()?
            .admit(peer, shared.clone(), packet[40..52].try_into().unwrap())?;
        self.resources
            .active_replies
            .fetch_add(1, Ordering::Relaxed);
        let budget = if tcp {
            MAX - 1
        } else {
            packet.len().min(MAX - 1)
        };
        Ok(Request::Query(
            plain,
            Box::new(Reply {
                shared,
                nonce,
                budget,
                question,
                resources: self.resources.clone(),
            }),
        ))
    }
}
impl Drop for Reply {
    fn drop(&mut self) {
        self.resources
            .active_replies
            .fetch_sub(1, Ordering::Relaxed);
    }
}
impl Reply {
    pub fn encrypt(mut self, bytes: &[u8]) -> io::Result<Vec<u8>> {
        let limit = self.budget - 48;
        let truncated;
        let answer = response(&self.question, bytes)?;
        let plain = if bytes.len() >= limit {
            let mut m = answer.truncate();
            m.edns = None;
            truncated = wire(&m)?;
            &truncated[..]
        } else {
            bytes
        };
        while self.nonce[12..] == [0; 12] {
            self.nonce[12..].copy_from_slice(&random::<12>()?)
        }
        let padded = (plain.len() + 1).next_multiple_of(64).min(limit);
        let mut out = RESPONSE.to_vec();
        out.extend(self.nonce);
        out.extend(self.shared.seal(&self.nonce, plain, padded)?);
        Ok(out)
    }
}

#[cfg(test)]
mod resource_tests {
    use super::*;

    #[test]
    fn poisoned_state_is_unavailable_without_waiting() {
        let counters = Arc::new(ResourceCounters::default());
        let state = Arc::new(Mutex::new(State::new(counters.clone())));
        let monitor = ResourceMonitor {
            state: Arc::downgrade(&state),
            counters: counters.clone(),
        };
        let poisoned = state.clone();
        assert!(
            std::thread::spawn(move || {
                let _guard = poisoned.lock().unwrap();
                panic!("poison test state");
            })
            .join()
            .is_err()
        );
        assert_eq!(monitor.snapshot(), None);

        let mut report = Vec::new();
        monitor.write(&mut report).unwrap();
        assert_eq!(
            String::from_utf8(report).unwrap(),
            "dnscrypt_state_ownership unavailable=true reason=poisoned\n"
        );
    }

    #[test]
    fn dropping_state_releases_reported_cache_entries() {
        let counters = Arc::new(ResourceCounters::default());
        let state = State::new(counters.clone());
        counters.shared_key_entries.store(4, Ordering::Relaxed);
        counters.replay_nonce_entries.store(7, Ordering::Relaxed);
        drop(state);
        assert_eq!(counters.shared_key_entries.load(Ordering::Relaxed), 0);
        assert_eq!(counters.replay_nonce_entries.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn evicted_cipher_payload_remains_counted_until_the_last_reply_owner_drops() {
        let counters = Arc::new(ResourceCounters::default());
        let mut state = State::new(counters.clone());
        let secret = Zeroizing::new([7; 32]);
        let key = *public_key(&secret).as_bytes();
        let first = SharedKey::new(Shared::new(2, key, &secret).unwrap(), counters.clone());
        let active_reply = first.clone();
        let cached = SharedKey::new(Shared::new(2, key, &secret).unwrap(), counters.clone());
        let peer = |i: u32| {
            let mut client = [0; 32];
            client[..4].copy_from_slice(&i.to_be_bytes());
            ([0; 32], client, 2)
        };

        state.admit(peer(0), first, [0; 12]).unwrap();
        for i in 1..=SHARED_KEY_CAPACITY {
            state
                .admit(peer(i as u32), cached.clone(), [0; 12])
                .unwrap();
        }

        assert_eq!(state.keys.len(), SHARED_KEY_CAPACITY);
        assert!(!state.keys.contains_key(&peer(0)));
        assert_eq!(
            counters.shared_key_payload_bytes.load(Ordering::Relaxed),
            2 * std::mem::size_of::<SharedKey>()
        );

        drop(active_reply);
        assert_eq!(
            counters.shared_key_payload_bytes.load(Ordering::Relaxed),
            std::mem::size_of::<SharedKey>()
        );
        drop(state);
        drop(cached);
        assert_eq!(counters.shared_key_payload_bytes.load(Ordering::Relaxed), 0);
    }
}

#[test]
fn bounded_state_evicts_oldest_entries() {
    let secret = Zeroizing::new([7; 32]);
    let counters = Arc::new(ResourceCounters::default());
    let shared = SharedKey::new(
        Shared::new(2, *public_key(&secret).as_bytes(), &secret).unwrap(),
        counters.clone(),
    );
    let mut state = State::new(counters);
    let peer = |i: u32| {
        let mut p = [0; 32];
        p[..4].copy_from_slice(&i.to_be_bytes());
        ([0; 32], p, 2)
    };
    for i in 0..8193 {
        state.admit(peer(i), shared.clone(), [0; 12]).unwrap();
    }
    assert_eq!(state.order.len(), 512);
    assert_eq!(state.keys.len(), 512);
    assert_eq!(state.recent.len(), 8192);
    assert_eq!(state.seen.len(), 8192);
    assert_eq!(
        state.resources.shared_key_entries.load(Ordering::Relaxed),
        512
    );
    assert_eq!(
        state.resources.replay_nonce_entries.load(Ordering::Relaxed),
        8192
    );
    assert!(!state.keys.contains_key(&peer(7680)));
    assert!(state.keys.contains_key(&peer(7681)));
    assert!(state.admit(peer(1), shared.clone(), [0; 12]).is_err());
    assert!(state.admit(peer(0), shared, [0; 12]).is_ok());
}
