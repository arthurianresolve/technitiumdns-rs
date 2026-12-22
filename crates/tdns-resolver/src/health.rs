//! Passive endpoint observations. Never insert an answer or start a probe.
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::Instant;

use super::{Datagram, MultiTargetKey, Namespace, PeerForwarder, ResolveError};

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

const MAX_KEY_BYTES: usize = 1024;
type QuestionKey = (MultiTargetKey, Arc<[u8]>);

const MAX_BACKOFF: Duration = Duration::from_secs(30);

#[derive(Default)]
pub(super) struct QuestionBackoff {
    state: Mutex<QuestionHistory>,
}

#[derive(Default)]
struct QuestionHistory {
    failures: HashMap<QuestionKey, (Instant, Duration)>,
    next_cleanup: Option<Instant>,
}

impl QuestionHistory {
    fn record(&mut self, key: &QuestionKey, now: Instant, failed: bool) {
        if !failed {
            self.failures.remove(key);
            return;
        }
        if self.failures.len() >= MAX_TARGETS && !self.failures.contains_key(key) {
            if self.next_cleanup.is_none_or(|at| now >= at) {
                self.failures.retain(|_, (due, _)| now < *due + MAX_BACKOFF);
                self.next_cleanup = Some(now + Duration::from_secs(1));
            }
            if self.failures.len() >= MAX_TARGETS {
                return;
            }
        }
        let delay = match self.failures.get(key) {
            Some(&(due, previous)) if now < due + MAX_BACKOFF => (previous * 2).min(MAX_BACKOFF),
            _ => Duration::from_secs(1),
        };
        self.failures.insert(key.clone(), (now + delay, delay));
    }
}

impl PeerForwarder {
    /// Enable passive scheduling on explicit multi-target routes.
    pub fn with_endpoint_health(mut self, enabled: bool) -> Self {
        self.health = enabled.then(Default::default);
        self
    }

    /// Delay an explicit racing peer after this question received SERVFAIL or a confirmed read timeout.
    pub fn with_question_backoff(mut self, enabled: bool) -> Self {
        self.question_backoff = enabled.then(Default::default);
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

pub(super) struct Observation {
    history: Arc<QuestionBackoff>,
    key: QuestionKey,
}

impl Observation {
    fn delayed(&self, now: Instant) -> bool {
        self.history
            .state
            .lock()
            .unwrap()
            .failures
            .get(&self.key)
            .is_some_and(|(due, _)| now < *due)
    }

    pub(super) fn record(&self, failed: bool) {
        self.history
            .state
            .lock()
            .unwrap()
            .record(&self.key, Instant::now(), failed);
    }
}

/// Encode once even for a wide race. No allocation when the feature is disabled.
pub(super) fn observations(
    peers: &[(PeerForwarder, Namespace)],
    request: &Datagram,
) -> Vec<Option<Observation>> {
    if peers.len() < 2
        || !peers
            .iter()
            .any(|(peer, _)| peer.question_backoff.is_some())
    {
        return Vec::new();
    }
    let Ok(mut wire) = request.encode_internal() else {
        return Vec::new();
    };
    if wire.len() > MAX_KEY_BYTES {
        return Vec::new();
    }
    wire[..2].fill(0);
    let query: Arc<[u8]> = wire.into();
    peers
        .iter()
        .map(|(peer, namespace)| {
            let history = peer.question_backoff.as_ref()?;
            let target = peer.target_key(*namespace);
            if query.len() + target.tls.as_ref().map_or(0, |key| key.dynamic_bytes())
                > MAX_KEY_BYTES
            {
                return None;
            }
            Some(Observation {
                history: Arc::clone(history),
                key: (target, Arc::clone(&query)),
            })
        })
        .collect()
}

// One bit per admitted target (resolve_first_success caps fanout at 64).
pub(super) fn schedule(
    candidates: &[(PeerForwarder, Namespace)],
    observations: &[Option<Observation>],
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
            || observations
                .get(index)
                .and_then(Option::as_ref)
                .is_some_and(|observation| observation.delayed(now))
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
    fn question_backoff_bounds_history_and_rearms_after_recovery() {
        let target = MultiTargetKey {
            namespace: Namespace {
                policy_view: 1,
                route: 1,
                route_generation: 1,
                validation_policy: 1,
                validation_generation: 1,
                policy_generation: 1,
            },
            peer: "127.0.0.1:53".parse().unwrap(),
            protocol: PeerProtocol::Udp,
            tls: None,
        };
        let now = Instant::now();
        let key = |n: usize| (target.clone(), Arc::<[u8]>::from(n.to_be_bytes()));
        let mut state = QuestionHistory::default();
        for index in 0..=MAX_TARGETS {
            state.record(&key(index), now, true);
        }
        assert_eq!(state.failures.len(), MAX_TARGETS);
        assert!(!state.failures.contains_key(&key(MAX_TARGETS)));
        for seconds in [2, 4, 8, 16, 30, 30] {
            state.record(&key(0), now, true);
            assert_eq!(
                state.failures[&key(0)].0,
                now + Duration::from_secs(seconds)
            );
        }
        state.record(&key(0), now, false);
        assert!(!state.failures.contains_key(&key(0)));
        state.record(&key(0), now, true);
        assert_eq!(state.failures[&key(0)].1, Duration::from_secs(1));
        state.record(&key(MAX_TARGETS), now + MAX_BACKOFF * 2, true);
        assert_eq!(state.failures.len(), 1);
    }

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
