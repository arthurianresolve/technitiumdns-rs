//! Opt-in reuse of locally authenticated positive DS/DNSKEY answers.
//! A cache belongs to one immutable route/view/trust configuration. It never
//! stores raw, unchecked, negative, alias, failed or pending responses.
use super::ValidationPolicy;
use crate::proto::{
    dnssec::{
        Proof, TrustAnchors,
        rdata::{DNSSECRData, RRSIG},
    },
    op::{DnsResponse, Message, Query, ResponseCode},
    rr::{DNSClass, LowerName, RData, Record, RecordType, SerialNumber},
};
use parking_lot::Mutex;
use std::{
    collections::{HashMap, VecDeque},
    mem::size_of,
    sync::{Arc, Weak},
    time::{Duration, Instant},
};

type Key = (LowerName, DNSClass, RecordType);

/// Shared only by handles using the exact same immutable trust-anchor object
/// and validation policy. Callers must also allocate a separate cache for each
/// route, view and configuration generation. Limits are hard-capped here.
#[derive(Clone)]
pub struct AuthenticatedCache {
    anchors: Arc<TrustAnchors>,
    policy: ValidationPolicy,
    entries: usize,
    bytes: usize,
    state: Arc<Mutex<State>>,
}

/// Weak, nonblocking observation of one authenticated cache. The handle does
/// not keep route state or cached DNS records alive.
#[derive(Clone)]
pub struct AuthenticatedCacheMonitor {
    state: Weak<Mutex<State>>,
    entry_limit: usize,
    byte_limit: usize,
}

impl AuthenticatedCacheMonitor {
    /// Configured per-route capacity for this cache.
    pub fn limits(&self) -> (usize, usize) {
        (self.entry_limit, self.byte_limit)
    }

    /// Current entries and charged bytes, or `None` when the cache is busy or
    /// its owning route has been released.
    pub fn try_usage(&self) -> Option<(usize, usize)> {
        let state = self.state.upgrade()?;
        let state = state.try_lock()?;
        Some((state.values.len(), state.bytes))
    }
}
#[derive(Default)]
struct State {
    values: HashMap<Key, Entry>,
    order: VecDeque<Key>,
    bytes: usize,
}
struct Entry {
    message: Message,
    stored: Instant,
    expires: Instant,
    windows: Vec<(SerialNumber, SerialNumber)>,
    charge: usize,
}
impl Entry {
    fn live(&self, now: Instant, wall: SerialNumber) -> bool {
        now >= self.stored
            && now < self.expires
            && self
                .windows
                .iter()
                .all(|(start, end)| wall >= *start && wall < *end)
    }
}
impl State {
    fn remove(&mut self, key: &Key) {
        if let Some(entry) = self.values.remove(key) {
            self.bytes -= entry.charge;
        }
        self.order.retain(|old| old != key);
    }
    fn purge(&mut self, now: Instant, wall: SerialNumber) {
        self.values.retain(|_, entry| {
            if entry.live(now, wall) {
                true
            } else {
                self.bytes -= entry.charge;
                false
            }
        });
        self.order.retain(|key| self.values.contains_key(key));
    }
}
impl AuthenticatedCache {
    /// A zero entry or byte budget disables retention. The maximum is 256
    /// entries and 4 MiB, including conservative parsed-record reservations.
    pub fn new(
        anchors: Arc<TrustAnchors>,
        policy: ValidationPolicy,
        entries: usize,
        bytes: usize,
    ) -> Self {
        Self {
            anchors,
            policy,
            entries: entries.min(256),
            bytes: bytes.min(4 * 1024 * 1024),
            state: Arc::default(),
        }
    }
    /// Retained entries and their conservative byte reservations. Expired
    /// entries remain charged until the next lookup or insertion purges them.
    pub fn usage(&self) -> (usize, usize) {
        let state = self.state.lock();
        (state.values.len(), state.bytes)
    }

    /// Create a weak observation handle that does not retain cache entries.
    pub fn monitor(&self) -> AuthenticatedCacheMonitor {
        AuthenticatedCacheMonitor {
            state: Arc::downgrade(&self.state),
            entry_limit: self.entries,
            byte_limit: self.bytes,
        }
    }

    pub(super) fn compatible(&self, anchors: &Arc<TrustAnchors>, policy: ValidationPolicy) -> bool {
        Arc::ptr_eq(&self.anchors, anchors) && self.policy == policy
    }
    fn key(query: &Query) -> Option<Key> {
        matches!(query.query_type(), RecordType::DS | RecordType::DNSKEY)
            .then(|| (query.name().into(), query.query_class(), query.query_type()))
    }
    pub(super) fn get(
        &self,
        query: &Query,
        id: u16,
        now: Instant,
        wall: SerialNumber,
    ) -> Option<DnsResponse> {
        let key = Self::key(query)?;
        let mut state = self.state.lock();
        state.purge(now, wall);
        let entry = state.values.get(&key)?;
        let age = u32::try_from(now.duration_since(entry.stored).as_secs()).unwrap_or(u32::MAX);
        let signature_limit = entry
            .windows
            .iter()
            .map(|(_, end)| end.get().wrapping_sub(wall.get()))
            .min()?;
        let mut message = entry.message.clone();
        message.metadata.id = id;
        message.queries = vec![query.clone()];
        for record in &mut message.answers {
            record.ttl = record.ttl.saturating_sub(age).min(signature_limit);
        }
        DnsResponse::from_message(message).ok()
    }
    pub(super) fn insert(
        &self,
        query: &Query,
        response: &DnsResponse,
        started: Instant,
        now: Instant,
        wall: SerialNumber,
    ) {
        let Some(key) = Self::key(query) else {
            return;
        };
        if self.entries == 0 || self.bytes == 0 {
            return;
        }
        let Some(entry) = Self::entry(query, response, started) else {
            return;
        };
        if entry.charge > self.bytes || !entry.live(now, wall) {
            return;
        }
        let mut state = self.state.lock();
        state.purge(now, wall);
        state.remove(&key);
        while state.values.len() >= self.entries || state.bytes > self.bytes - entry.charge {
            let Some(victim) = state.order.front().cloned() else {
                return;
            };
            state.remove(&victim);
        }
        state.bytes += entry.charge;
        state.order.push_back(key.clone());
        state.values.insert(key, entry);
    }
    fn entry(query: &Query, response: &DnsResponse, started: Instant) -> Option<Entry> {
        if response.response_code != ResponseCode::NoError
            || response.truncation
            || response.answers.is_empty()
            || response.answers.len() > 64
            || response.as_buffer().len() > 16 * 1024
            || response.queries.as_slice() != [query.clone()]
        {
            return None;
        }
        let mut ttl = u32::MAX;
        let mut data = 0;
        let mut windows = Vec::new();
        for record in &response.answers {
            if record.name != *query.name()
                || record.dns_class != query.query_class()
                || record.proof != Proof::Secure
            {
                return None;
            }
            ttl = ttl.min(record.ttl);
            match &record.data {
                RData::DNSSEC(DNSSECRData::DNSKEY(_))
                    if query.query_type() == RecordType::DNSKEY =>
                {
                    data += 1;
                }
                RData::DNSSEC(DNSSECRData::DS(_)) if query.query_type() == RecordType::DS => {
                    data += 1;
                }
                _ => {
                    let sig = record.try_borrow::<RRSIG>()?;
                    if sig.data().input().type_covered != query.query_type() {
                        return None;
                    }
                    ttl = ttl.min(sig.data().input().original_ttl);
                    windows.push((
                        sig.data().input().sig_inception,
                        sig.data().input().sig_expiration,
                    ));
                }
            }
        }
        if data == 0 || windows.is_empty() || ttl == 0 {
            return None;
        }
        // Discard all unrelated sections and options. Reserve for both parsed
        // records and wire data; the cache never retains the original buffer.
        let mut message: Message = response.clone().into();
        message.authorities.clear();
        message.additionals.clear();
        message.edns = None;
        message.authorities.shrink_to_fit();
        message.additionals.shrink_to_fit();
        let wire = message.to_vec().ok()?.len();
        let charge = size_of::<Entry>()
            + size_of::<Key>()
            + query.name().len() * 2
            + message.answers.len() * (size_of::<Record>() + 512)
            + windows.len() * size_of::<(SerialNumber, SerialNumber)>()
            + wire * 2;
        Some(Entry {
            message,
            stored: started,
            expires: started + Duration::from_secs(u64::from(ttl)),
            windows,
            charge,
        })
    }
}
