//! Passive endpoint observations. Never insert an answer or start a probe.
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use tokio::time::Instant;

use super::{MultiTargetKey, Namespace, PeerForwarder, ResolveError};

const MAX_TARGETS: usize = 1024;
const RETRY: Duration = Duration::from_secs(10);
const HEDGE: Duration = Duration::from_millis(50);

#[derive(Default)]
pub(super) struct Health {
    failures: Mutex<HashMap<MultiTargetKey, (u8, Instant)>>,
}

impl Health {
    fn observe(&self, key: MultiTargetKey, now: Instant, error: Option<&ResolveError>) {
        let mut failures = self.failures.lock().unwrap();
        match error {
            None => {
                failures.remove(&key);
            }
            Some(ResolveError::Io(_) | ResolveError::TimedOut) => {
                if failures.len() >= MAX_TARGETS && !failures.contains_key(&key) {
                    failures.retain(|_, (_, until)| now < *until);
                    if failures.len() >= MAX_TARGETS {
                        return;
                    }
                }
                let (count, until) = failures.entry(key).or_insert((0, now));
                *count = if now >= *until {
                    1
                } else {
                    count.saturating_add(1)
                };
                *until = now + RETRY;
            }
            _ => {}
        }
    }

    fn impaired(&self, key: &MultiTargetKey, now: Instant) -> bool {
        self.failures
            .lock()
            .unwrap()
            .get(key)
            .is_some_and(|&(count, until)| count >= 3 && now < until)
    }
}

impl PeerForwarder {
    /// Enable passive scheduling on explicit multi-target routes.
    pub fn with_endpoint_health(mut self, enabled: bool) -> Self {
        self.health = enabled.then(Default::default);
        self
    }

    pub(super) fn target_key(&self, namespace: Namespace) -> MultiTargetKey {
        MultiTargetKey {
            namespace,
            peer: self.peer,
            protocol: self.protocol,
            tls: self.tls.as_ref().map(|route| route.key.clone()),
        }
    }

    pub(super) fn observe_exchange(&self, namespace: Namespace, error: Option<&ResolveError>) {
        if let Some(health) = &self.health {
            health.observe(self.target_key(namespace), Instant::now(), error);
        }
    }
}

// One bit per admitted target (resolve_first_success caps fanout at 64).
pub(super) fn schedule(
    candidates: &[(PeerForwarder, Namespace)],
    now: Instant,
    deadline: Instant,
) -> (u64, Instant) {
    if candidates.len() < 2 || deadline.saturating_duration_since(now) <= HEDGE * 2 {
        return (0, now);
    }
    let mut delayed = 0;
    let mut ready = false;
    for (index, (peer, namespace)) in candidates.iter().enumerate() {
        if peer
            .health
            .as_ref()
            .is_some_and(|state| state.impaired(&peer.target_key(*namespace), now))
        {
            delayed |= 1_u64 << index;
        } else {
            ready = true;
        }
    }
    (if ready { delayed } else { 0 }, now + HEDGE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PeerProtocol;

    #[test]
    fn s05_failure_001_transport_backoff_is_scoped_and_expires() {
        let state = Health::default();
        let now = Instant::now();
        let key = MultiTargetKey {
            namespace: Namespace {
                policy_view: 1,
                route: 1,
                route_generation: 1,
                validation_policy: 0,
                validation_generation: 1,
                policy_generation: 1,
            },
            peer: "127.0.0.1:53".parse().unwrap(),
            protocol: PeerProtocol::Udp,
            tls: None,
        };
        for error in [
            ResolveError::Busy,
            ResolveError::ClientWaitTimedOut,
            ResolveError::TimedOut,
            ResolveError::TimedOut,
        ] {
            state.observe(key.clone(), now, Some(&error));
        }
        assert!(!state.impaired(&key, now));
        state.observe(key.clone(), now, Some(&ResolveError::TimedOut));
        assert!(state.impaired(&key, now));
        let mut other = key.clone();
        other.namespace.policy_view += 1;
        assert!(!state.impaired(&other, now));
        assert!(!state.impaired(&key, now + RETRY));
        state.observe(key.clone(), now, None);
        assert!(!state.impaired(&key, now));
    }
}
