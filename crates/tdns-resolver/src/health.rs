//! Passive endpoint observations. Never insert an answer or start a probe.
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::Instant;

use super::{
    Datagram, MAX_MULTI_TARGETS, MultiTargetKey, Namespace, PeerForwarder, ResolveError,
    target_delay_bit,
};

#[path = "health/adaptive.rs"]
mod adaptive;
pub use adaptive::HealthSettings;

const MAX_TARGETS: usize = 1024;
const RETRY: Duration = Duration::from_secs(10);
const HEDGE: Duration = Duration::from_millis(50);

#[derive(Default)]
pub(super) struct Health {
    failures: Mutex<HashMap<MultiTargetKey, (u8, Instant)>>,
    adaptive: Option<adaptive::Adaptive>,
}

impl Health {
    fn observe(&self, key: MultiTargetKey, now: Instant, error: Option<&ResolveError>) {
        if let Some(adaptive) = &self.adaptive {
            adaptive.observe(key, now, error, None);
            return;
        }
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
        if let Some(adaptive) = &self.adaptive {
            return adaptive.impaired(key, now);
        }
        self.failures
            .lock()
            .unwrap()
            .get(key)
            .is_some_and(|&(count, until)| count >= 3 && now < until)
    }
}

pub(super) struct ExchangeObservation {
    health: Arc<Health>,
    key: MultiTargetKey,
    started: Instant,
    complete: bool,
}
impl ExchangeObservation {
    pub fn complete(mut self) {
        self.complete = true;
    }
}
impl Drop for ExchangeObservation {
    fn drop(&mut self) {
        if !self.complete
            && let Some(adaptive) = &self.health.adaptive
        {
            adaptive.cancelled(&self.key, self.started.elapsed());
        }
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

    /// Enable latency-aware explicit forwarding and bounded demand-driven
    /// recovery. Existing passive scheduling remains available separately.
    pub fn with_adaptive_endpoint_health(
        mut self,
        settings: HealthSettings,
    ) -> Result<Self, ResolveError> {
        settings.validate()?;
        self.health = Some(Arc::new(Health {
            adaptive: Some(adaptive::Adaptive::new(settings)),
            ..Health::default()
        }));
        Ok(self)
    }

    pub(super) fn exchange_observation(&self, namespace: Namespace) -> Option<ExchangeObservation> {
        let health = self
            .health
            .as_ref()
            .filter(|h| h.adaptive.is_some())?
            .clone();
        Some(ExchangeObservation {
            health,
            key: self.target_key(namespace),
            started: Instant::now(),
            complete: false,
        })
    }

    pub(super) fn recovery_lease(
        &self,
        namespace: Namespace,
    ) -> Result<Option<adaptive::Recovery>, ResolveError> {
        match self
            .health
            .as_ref()
            .and_then(|health| health.adaptive.as_ref())
        {
            Some(health) => health.reserve(self.target_key(namespace), Instant::now()),
            None => Ok(None),
        }
    }

    /// Delay an explicit racing peer after this question received SERVFAIL or a confirmed read timeout.
    ///
    /// For DoH the complete POST must flush through TLS. For DoQ the peer must
    /// acknowledge the finished request stream. Setup deadlines, queued writes
    /// and cancellation by another winner leave this history unchanged.
    pub fn with_question_backoff(mut self, enabled: bool) -> Self {
        if enabled != self.question_backoff.is_some() {
            self.question_backoff = enabled.then(Default::default);
            self.reset_doh_pool();
        }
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

    pub(super) fn observe_exchange(
        &self,
        namespace: Namespace,
        error: Option<&ResolveError>,
        elapsed: Duration,
    ) {
        if let Some(health) = &self.health {
            if let Some(adaptive) = &health.adaptive {
                adaptive.observe(
                    self.target_key(namespace),
                    Instant::now(),
                    error,
                    Some(elapsed),
                );
            } else {
                health.observe(self.target_key(namespace), Instant::now(), error);
            }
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

// One bit per admitted target. Keep the route cap coupled to the mask width.
pub(super) fn schedule(
    candidates: &[(PeerForwarder, Namespace)],
    observations: &[Option<Observation>],
    now: Instant,
    deadline: Instant,
) -> (u64, Instant) {
    if candidates.len() < 2 || candidates.len() > MAX_MULTI_TARGETS {
        return (0, now);
    }
    let fastest = candidates
        .iter()
        .filter_map(|(peer, namespace)| {
            let health = peer.health.as_ref()?.adaptive.as_ref()?;
            (!health.impaired(&peer.target_key(*namespace), now))
                .then(|| {
                    health
                        .latency(&peer.target_key(*namespace), now)
                        .map(|latency| (latency, health.settings))
                })
                .flatten()
        })
        .min_by_key(|(latency, _)| *latency);
    let initial = candidates
        .iter()
        .find_map(|(peer, _)| {
            peer.health
                .as_ref()?
                .adaptive
                .as_ref()
                .map(|health| Duration::from_millis(health.settings.hedge_initial_ms))
        })
        .unwrap_or(HEDGE);
    let hedge = fastest.map_or(initial, |(latency, settings)| {
        (latency * 2).clamp(
            Duration::from_millis(settings.hedge_min_ms),
            Duration::from_millis(settings.hedge_max_ms),
        )
    });
    if deadline.saturating_duration_since(now) <= hedge * 2 {
        return (0, now);
    }
    let mut delayed = 0;
    let mut ready = false;
    for (index, (peer, namespace)) in candidates.iter().enumerate() {
        if peer
            .health
            .as_ref()
            .is_some_and(|state| state.impaired(&peer.target_key(*namespace), now))
            || fastest.is_some_and(|(fast, _)| {
                peer.health
                    .as_ref()
                    .and_then(|h| h.adaptive.as_ref())
                    .is_some_and(|h| {
                        h.latency(&peer.target_key(*namespace), now)
                            .unwrap_or(Duration::from_millis(h.settings.hedge_initial_ms))
                            > fast + fast / 4
                    })
            })
            || observations
                .get(index)
                .and_then(Option::as_ref)
                .is_some_and(|observation| observation.delayed(now))
        {
            let Some(bit) = target_delay_bit(index) else {
                return (0, now);
            };
            delayed |= bit;
        } else {
            ready = true;
        }
    }
    (if ready { delayed } else { 0 }, now + hedge)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PeerProtocol;

    #[test]
    fn s05_multi_cap_target_mask_rejects_unrepresentable_indices() {
        assert_eq!(MAX_MULTI_TARGETS, u64::BITS as usize);
        assert_eq!(target_delay_bit(0), Some(1));
        assert_eq!(target_delay_bit(MAX_MULTI_TARGETS - 1), Some(1_u64 << 63));
        assert_eq!(target_delay_bit(MAX_MULTI_TARGETS), None);
        assert_eq!(target_delay_bit(usize::MAX), None);
    }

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

#[cfg(test)]
#[path = "health/encrypted.rs"]
mod encrypted;
