//! Bounded, namespace-scoped warm results for the validating UDP adapter.

use std::collections::HashMap;
use std::mem::size_of;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use hickory_net::NetError;
use hickory_proto::dnssec::TrustAnchors;
use hickory_proto::op::DnsResponse;
use tdns_cache::{CacheLimits, Namespace};
use tdns_transport::OutboundSources;
use tdns_wire::datagram::Datagram;
use tokio::sync::Mutex;
use tokio::time::{Instant, timeout_at};

use super::delegation::VerifiedDelegationCache;
use super::{
    BogusReason, ValidatedA, ValidationError, checked_question_name,
    validate_forwarded_a_with_delegation,
};
use crate::validate_peer;

// The pinned CacheZoneManager default failure-record TTL is ten seconds.
const BAD_CACHE_TTL: u32 = 10;

#[derive(Clone, Eq, Hash, PartialEq)]
struct Key {
    namespace: Namespace,
    name: String,
}

#[derive(Clone)]
enum Outcome {
    Validated(ValidatedA),
    Bogus {
        response: DnsResponse,
        reason: Option<BogusReason>,
    },
}

impl Outcome {
    fn wire_len(&self) -> usize {
        match self {
            Self::Validated(value) => value.response.as_buffer().len(),
            Self::Bogus { response, .. } => response.as_buffer().len(),
        }
    }

    fn ttl(&self) -> Option<u32> {
        match self {
            Self::Validated(value) => value.cache_ttl(),
            Self::Bogus { .. } => Some(BAD_CACHE_TTL),
        }
    }

    fn warm_reply(&self, request: &Datagram, limit: u16, age: u64) -> Option<Datagram> {
        match self {
            Self::Validated(value) if value.cache_ttl().is_some() => {
                value.client_reply_aged(request, limit, age, false).ok()
            }
            Self::Validated(_) => None,
            Self::Bogus { response, reason } => {
                if request.has_edns() && reason.is_none() {
                    return None;
                }
                let mut wire = Datagram::decode(&response.to_vec().ok()?).ok()?;
                wire.age_resource_records(age);
                let response = DnsResponse::from_buffer(wire.encode_public().ok()?).ok()?;
                let error = ValidationError::BogusAnswer {
                    response: Box::new(response),
                    reason: *reason,
                };
                error
                    .edns_client_reply(request, limit)
                    .or_else(|| error.no_edns_client_reply(request, limit))
            }
        }
    }
}

struct Entry {
    outcome: Outcome,
    stored_at: Instant,
    expires_at: Instant,
    charge: usize,
}

#[derive(Default)]
struct State {
    entries: HashMap<Key, Entry>,
    bytes: usize,
}

impl State {
    fn purge_expired(&mut self, now: Instant) {
        let mut reclaimed = 0;
        self.entries.retain(|_, entry| {
            if entry.expires_at <= now {
                reclaimed += entry.charge;
                false
            } else {
                true
            }
        });
        self.bytes -= reclaimed;
    }

    fn insert(&mut self, key: Key, outcome: Outcome, limits: CacheLimits, now: Instant) {
        let Some(ttl) = outcome.ttl() else {
            return;
        };
        let Some(expires_at) = now.checked_add(Duration::from_secs(u64::from(ttl))) else {
            return;
        };
        let Some(charge) = outcome
            .wire_len()
            .checked_mul(3)
            .and_then(|bytes| bytes.checked_add(key.name.len()))
            .and_then(|bytes| bytes.checked_add(size_of::<Entry>() + size_of::<Key>()))
        else {
            return;
        };
        if charge > limits.bytes.get() {
            return;
        }
        self.purge_expired(now);
        let old_charge = self.entries.get(&key).map_or(0, |entry| entry.charge);
        let Some(next_bytes) = self
            .bytes
            .checked_sub(old_charge)
            .and_then(|value| value.checked_add(charge))
        else {
            return;
        };
        if (old_charge == 0 && self.entries.len() >= limits.entries.get())
            || next_bytes > limits.bytes.get()
        {
            return;
        }
        self.bytes = next_bytes;
        self.entries.insert(
            key,
            Entry {
                outcome,
                stored_at: now,
                expires_at,
                charge,
            },
        );
    }
}

/// A checked UDP forwarding path with a bounded warm cache. A caller supplies
/// the private route and validation generation in `Namespace`; a new instance
/// is required when the trusted anchor set changes.
#[derive(Clone)]
pub struct ValidatingUdpForwarder {
    peer: SocketAddr,
    sources: OutboundSources,
    anchors: Arc<TrustAnchors>,
    limits: CacheLimits,
    server_limit: u16,
    state: Arc<Mutex<State>>,
    delegation: Arc<VerifiedDelegationCache>,
}

impl ValidatingUdpForwarder {
    pub fn new(
        peer: SocketAddr,
        sources: OutboundSources,
        anchors: Arc<TrustAnchors>,
        limits: CacheLimits,
        server_limit: u16,
    ) -> Result<Self, ValidationError> {
        validate_peer(peer).map_err(|_| ValidationError::InvalidPeer)?;
        if anchors.is_empty() {
            return Err(ValidationError::MissingRootTrustAnchor);
        }
        Ok(Self {
            peer,
            sources,
            anchors,
            limits,
            server_limit,
            state: Arc::new(Mutex::new(State::default())),
            delegation: Arc::new(VerifiedDelegationCache::new(limits)),
        })
    }

    pub async fn resolve(
        &self,
        request: &Datagram,
        namespace: Namespace,
        deadline: Instant,
    ) -> Result<Datagram, ValidationError> {
        let name = checked_question_name(request)?;
        if deadline <= Instant::now() {
            return Err(ValidationError::Network(NetError::Timeout));
        }
        let key = Key {
            namespace,
            name: name.to_ascii().to_ascii_lowercase(),
        };
        let cached = {
            let mut state = timeout_at(deadline, self.state.lock())
                .await
                .map_err(|_| ValidationError::Network(NetError::Timeout))?;
            let now = Instant::now();
            if state
                .entries
                .get(&key)
                .is_some_and(|entry| entry.expires_at <= now)
                && let Some(expired) = state.entries.remove(&key)
            {
                state.bytes -= expired.charge;
            }
            state.entries.get(&key).map(|entry| {
                (
                    entry.outcome.clone(),
                    now.duration_since(entry.stored_at).as_secs(),
                )
            })
        };
        if let Some((outcome, age)) = cached
            && let Some(reply) = outcome.warm_reply(request, self.server_limit, age)
        {
            return Ok(reply);
        }
        let outcome = match validate_forwarded_a_with_delegation(
            request,
            self.peer,
            self.sources,
            Arc::clone(&self.anchors),
            deadline,
            Some((namespace, Arc::clone(&self.delegation))),
        )
        .await
        {
            Ok(value) => Outcome::Validated(value),
            Err(ValidationError::BogusAnswer { response, reason }) => Outcome::Bogus {
                response: *response,
                reason,
            },
            Err(error) => return Err(error),
        };
        let reply = match &outcome {
            Outcome::Validated(value) => value.client_reply(request, self.server_limit)?,
            Outcome::Bogus { response, reason } => {
                let error = ValidationError::BogusAnswer {
                    response: Box::new(response.clone()),
                    reason: *reason,
                };
                error
                    .edns_client_reply(request, self.server_limit)
                    .or_else(|| error.no_edns_client_reply(request, self.server_limit))
                    .ok_or(ValidationError::InvalidResponse)?
            }
        };
        if deadline <= Instant::now() {
            return Err(ValidationError::Network(NetError::Timeout));
        }
        let mut state = timeout_at(deadline, self.state.lock())
            .await
            .map_err(|_| ValidationError::Network(NetError::Timeout))?;
        state.insert(key, outcome, self.limits, Instant::now());
        Ok(reply)
    }

    pub async fn cache_entries(&self) -> usize {
        let mut state = self.state.lock().await;
        state.purge_expired(Instant::now());
        state.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;

    use hickory_proto::op::Message;

    use super::*;

    fn key(view: u64) -> Key {
        Key {
            namespace: Namespace {
                policy_view: view,
                route: 1,
                route_generation: 1,
                validation_policy: 1,
                validation_generation: 1,
                policy_generation: 1,
            },
            name: "lab.example.com.".into(),
        }
    }

    fn bogus() -> Outcome {
        Outcome::Bogus {
            response: DnsResponse::from_buffer(
                Message::response(7, hickory_proto::op::OpCode::Query)
                    .to_vec()
                    .unwrap(),
            )
            .unwrap(),
            reason: Some(BogusReason::Signature),
        }
    }

    #[test]
    fn failure_cache_is_partitioned_bounded_and_expires() {
        let limits = CacheLimits {
            entries: NonZeroUsize::new(1).unwrap(),
            bytes: NonZeroUsize::new(4096).unwrap(),
        };
        let now = Instant::now();
        let mut state = State::default();
        state.insert(key(1), bogus(), limits, now);
        assert_eq!(state.entries.len(), 1);
        assert!(state.bytes > 0);
        state.insert(key(2), bogus(), limits, now);
        assert!(!state.entries.contains_key(&key(2)));
        state.purge_expired(now + Duration::from_secs(BAD_CACHE_TTL as u64 - 1));
        assert_eq!(state.entries.len(), 1);
        state.purge_expired(now + Duration::from_secs(BAD_CACHE_TTL as u64));
        assert!(state.entries.is_empty());
        assert_eq!(state.bytes, 0);
        state.insert(key(2), bogus(), limits, now + Duration::from_secs(10));
        assert!(state.entries.contains_key(&key(2)));

        let too_small = CacheLimits {
            bytes: NonZeroUsize::new(1).unwrap(),
            ..limits
        };
        state.purge_expired(now + Duration::from_secs(20));
        state.insert(key(1), bogus(), too_small, now + Duration::from_secs(20));
        assert!(state.entries.is_empty());
        assert_eq!(state.bytes, 0);
    }
}
