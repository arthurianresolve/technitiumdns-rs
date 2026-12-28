//! Bounded passive latency history and demand-driven recovery leases.
use crate::{MultiTargetKey, ResolveError};
use serde::Deserialize;
use std::{
    collections::HashMap,
    io::{self, Read},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::time::Instant;
const MAX_TARGETS: usize = 1024;

/// Opt-in scheduling for configured explicit forwarding targets. Milliseconds
/// are used in JSON. No background traffic is created by these settings.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HealthSettings {
    /// Smallest delay, in milliseconds, before a competing route is hedged.
    pub hedge_min_ms: u64,
    /// Largest delay, in milliseconds, before a competing route is hedged.
    pub hedge_max_ms: u64,
    /// Initial hedge delay, in milliseconds, used before a route has an RTT sample.
    pub hedge_initial_ms: u64,
    /// Base delay, in milliseconds, between retries after an endpoint failure.
    pub retry_min_ms: u64,
    /// Maximum delay, in milliseconds, reached by exponential retry backoff.
    pub retry_max_ms: u64,
    /// Number of recorded I/O or timeout failures required to mark a route impaired.
    pub failure_threshold: u8,
    /// Maximum number of concurrent demand-driven recovery probes for this shared forwarder.
    pub max_recovery_probes: usize,
    /// Age, in seconds, after which latency and failure observations are no longer used.
    pub history_secs: u64,
}
impl Default for HealthSettings {
    fn default() -> Self {
        Self {
            hedge_min_ms: 5,
            hedge_max_ms: 250,
            hedge_initial_ms: 50,
            retry_min_ms: 1000,
            retry_max_ms: 30000,
            failure_threshold: 3,
            max_recovery_probes: 2,
            history_secs: 300,
        }
    }
}
impl HealthSettings {
    /// Parse and validate an adaptive-health JSON configuration, capped at 4 KiB.
    pub fn read(reader: impl Read) -> io::Result<Self> {
        let mut bytes = Vec::new();
        reader.take(4097).read_to_end(&mut bytes)?;
        if bytes.len() > 4096 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "health configuration exceeds 4 KiB",
            ));
        }
        let settings: Self = serde_json::from_slice(&bytes).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid adaptive health configuration",
            )
        })?;
        settings.validate().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "adaptive health limits out of range",
            )
        })?;
        Ok(settings)
    }
    pub(crate) fn validate(self) -> Result<(), ResolveError> {
        if self.hedge_min_ms == 0
            || self.hedge_min_ms > self.hedge_initial_ms
            || self.hedge_initial_ms > self.hedge_max_ms
            || self.hedge_max_ms > 1000
            || self.retry_min_ms == 0
            || self.retry_min_ms > self.retry_max_ms
            || self.retry_max_ms > 300000
            || !(1..=16).contains(&self.failure_threshold)
            || !(1..=64).contains(&self.max_recovery_probes)
            || !(1..=3600).contains(&self.history_secs)
        {
            return Err(ResolveError::InvalidLimits);
        }
        Ok(())
    }
}
#[derive(Default)]
struct History {
    targets: HashMap<MultiTargetKey, Endpoint>,
    probes: usize,
}
struct Endpoint {
    failures: u8,
    next: Instant,
    seen: Instant,
    rtt_us: Option<u64>,
    probing: bool,
}
pub(super) struct Adaptive {
    pub settings: HealthSettings,
    state: Arc<Mutex<History>>,
}
impl Adaptive {
    pub fn new(settings: HealthSettings) -> Self {
        Self {
            settings,
            state: Arc::default(),
        }
    }
    pub fn observe(
        &self,
        key: MultiTargetKey,
        now: Instant,
        error: Option<&ResolveError>,
        elapsed: Option<Duration>,
    ) {
        if error.is_some_and(|e| !matches!(e, ResolveError::Io(_) | ResolveError::TimedOut)) {
            return;
        }
        let mut state = self.state.lock().unwrap();
        if !state.targets.contains_key(&key) && state.targets.len() >= MAX_TARGETS {
            let retention = Duration::from_secs(self.settings.history_secs);
            state
                .targets
                .retain(|_, e| e.probing || now.saturating_duration_since(e.seen) < retention);
            if state.targets.len() >= MAX_TARGETS {
                return;
            }
        }
        let entry = state.targets.entry(key).or_insert(Endpoint {
            failures: 0,
            next: now,
            seen: now,
            rtt_us: None,
            probing: false,
        });
        if now.saturating_duration_since(entry.seen)
            >= Duration::from_secs(self.settings.history_secs)
        {
            entry.failures = 0;
            entry.rtt_us = None;
        }
        entry.seen = now;
        if error.is_none() {
            entry.failures = 0;
            entry.next = now;
            if let Some(elapsed) = elapsed {
                let sample = elapsed.as_micros().clamp(1, 10_000_000) as u64;
                entry.rtt_us = Some(entry.rtt_us.map_or(sample, |old| (old * 7 + sample) / 8));
            }
        } else {
            entry.failures = entry.failures.saturating_add(1);
            let shift = entry
                .failures
                .saturating_sub(self.settings.failure_threshold)
                .min(16);
            let delay = self
                .settings
                .retry_min_ms
                .saturating_mul(1_u64 << shift)
                .min(self.settings.retry_max_ms);
            entry.next = now + Duration::from_millis(delay);
        }
    }
    pub fn impaired(&self, key: &MultiTargetKey, now: Instant) -> bool {
        self.state
            .lock()
            .unwrap()
            .targets
            .get(key)
            .is_some_and(|e| {
                e.failures >= self.settings.failure_threshold
                    && now.saturating_duration_since(e.seen)
                        < Duration::from_secs(self.settings.history_secs)
            })
    }
    pub fn latency(&self, key: &MultiTargetKey, now: Instant) -> Option<Duration> {
        let state = self.state.lock().unwrap();
        let e = state.targets.get(key)?;
        (now.saturating_duration_since(e.seen) < Duration::from_secs(self.settings.history_secs))
            .then_some(e.rtt_us)
            .flatten()
            .map(Duration::from_micros)
    }
    pub fn cancelled(&self, key: &MultiTargetKey, elapsed: Duration) {
        let mut state = self.state.lock().unwrap();
        if let Some(entry) = state.targets.get_mut(key)
            && let Some(previous) = entry.rtt_us
        {
            // A cancelled racing loser gives a lower bound, not a timeout.
            let sample = (elapsed.as_micros().min(10_000_000) as u64).max(previous);
            entry.rtt_us = Some((previous * 7 + sample) / 8);
        }
    }

    /// Reserve a recovery probe only while the endpoint's failure history is live.
    ///
    /// A retry deadline can outlive `history_secs`. Expire stale state before
    /// checking that deadline so an endpoint already treated as healthy by
    /// `impaired` cannot have its first request rejected by an old backoff.
    pub fn reserve(
        &self,
        key: MultiTargetKey,
        now: Instant,
    ) -> Result<Option<Recovery>, ResolveError> {
        let mut state = self.state.lock().unwrap();
        let Some(e) = state.targets.get(&key) else {
            return Ok(None);
        };
        if !e.probing
            && now.saturating_duration_since(e.seen)
                >= Duration::from_secs(self.settings.history_secs)
        {
            let e = state.targets.get_mut(&key).unwrap();
            e.failures = 0;
            e.next = now;
            e.seen = now;
            e.rtt_us = None;
        }
        let e = state.targets.get(&key).unwrap();
        if e.failures < self.settings.failure_threshold {
            return Ok(None);
        }
        if e.probing || now < e.next || state.probes >= self.settings.max_recovery_probes {
            return Err(ResolveError::Busy);
        }
        let e = state.targets.get_mut(&key).unwrap();
        e.probing = true;
        // Cancellation also spaces subsequent attempts; leases never create a query.
        e.next = now + Duration::from_millis(self.settings.retry_min_ms);
        state.probes += 1;
        Ok(Some(Recovery {
            state: self.state.clone(),
            key,
        }))
    }
}
pub(crate) struct Recovery {
    state: Arc<Mutex<History>>,
    key: MultiTargetKey,
}
impl Drop for Recovery {
    fn drop(&mut self) {
        let mut state = self.state.lock().unwrap();
        if let Some(e) = state.targets.get_mut(&self.key) {
            e.probing = false;
        }
        state.probes = state.probes.saturating_sub(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn key(route: u64) -> MultiTargetKey {
        MultiTargetKey {
            namespace: crate::Namespace {
                route,
                policy_view: 0,
                route_generation: 0,
                validation_policy: 0,
                validation_generation: 0,
                policy_generation: 0,
            },
            peer: "127.0.0.1:53".parse().unwrap(),
            protocol: crate::PeerProtocol::Udp,
            tls: None,
        }
    }
    #[test]
    fn s05_failure_001_adaptive_retry_caps_recovery_is_scoped_and_leases_release() {
        let settings = HealthSettings {
            failure_threshold: 1,
            retry_min_ms: 10,
            retry_max_ms: 40,
            max_recovery_probes: 1,
            ..HealthSettings::default()
        };
        let health = Adaptive::new(settings);
        let now = Instant::now();
        let a = key(1);
        let b = key(2);
        for k in [&a, &b] {
            health.observe(k.clone(), now, Some(&ResolveError::TimedOut), None);
        }
        assert!(health.reserve(a.clone(), now).is_err());
        let first = health
            .reserve(a.clone(), now + Duration::from_millis(10))
            .unwrap()
            .unwrap();
        assert!(
            health
                .reserve(a.clone(), now + Duration::from_millis(20))
                .is_err()
        );
        assert!(
            health
                .reserve(b.clone(), now + Duration::from_millis(20))
                .is_err()
        );
        drop(first);
        let second = health
            .reserve(b, now + Duration::from_millis(20))
            .unwrap()
            .unwrap();
        drop(second);
        for _ in 0..10 {
            health.observe(a.clone(), now, Some(&ResolveError::TimedOut), None);
        }
        assert!(
            health
                .reserve(a.clone(), now + Duration::from_millis(39))
                .is_err()
        );
        assert!(
            health
                .reserve(a.clone(), now + Duration::from_millis(40))
                .unwrap()
                .is_some()
        );
        health.observe(a.clone(), now, None, Some(Duration::from_millis(8)));
        assert!(!health.impaired(&a, now));
        assert_eq!(health.latency(&a, now), Some(Duration::from_millis(8)));
    }

    #[test]
    fn s05_failure_001_expired_history_cannot_block_first_request_after_backoff() {
        let settings = HealthSettings {
            retry_min_ms: 100,
            retry_max_ms: 300000,
            failure_threshold: 1,
            history_secs: 1,
            ..HealthSettings::default()
        };
        let health = Adaptive::new(settings);
        let now = Instant::now();
        let endpoint = key(1);
        for _ in 0..4 {
            health.observe(endpoint.clone(), now, Some(&ResolveError::TimedOut), None);
        }

        let after_history = now + Duration::from_secs(2);
        assert!(!health.impaired(&endpoint, after_history));
        assert_eq!(health.latency(&endpoint, after_history), None);
        assert!(
            health
                .reserve(endpoint.clone(), after_history)
                .unwrap()
                .is_none()
        );

        health.observe(
            endpoint.clone(),
            after_history,
            Some(&ResolveError::TimedOut),
            None,
        );
        assert!(
            health
                .reserve(endpoint, after_history + Duration::from_millis(100))
                .unwrap()
                .is_some()
        );
    }
    #[test]
    fn s05_failure_001_cancelled_race_updates_only_a_latency_lower_bound() {
        let health = Adaptive::new(HealthSettings::default());
        let now = Instant::now();
        let endpoint = key(1);
        health.observe(endpoint.clone(), now, None, Some(Duration::from_millis(8)));
        health.cancelled(&endpoint, Duration::from_millis(80));
        assert_eq!(
            health.latency(&endpoint, now),
            Some(Duration::from_millis(17))
        );
        assert!(!health.impaired(&endpoint, now));
        health.cancelled(&key(2), Duration::from_secs(1));
        assert_eq!(health.state.lock().unwrap().targets.len(), 1);
    }

    #[test]
    fn s05_forward_002_latency_estimates_and_history_stay_bounded() {
        let health = Adaptive::new(HealthSettings::default());
        let now = Instant::now();
        let first = key(0);
        health.observe(first.clone(), now, None, Some(Duration::from_millis(8)));
        health.observe(first.clone(), now, None, Some(Duration::from_millis(16)));
        assert_eq!(health.latency(&first, now), Some(Duration::from_millis(9)));
        for n in 1..=MAX_TARGETS {
            health.observe(key(n as u64), now, None, Some(Duration::from_millis(1)));
        }
        assert_eq!(health.state.lock().unwrap().targets.len(), MAX_TARGETS);
        assert_eq!(health.latency(&key(MAX_TARGETS as u64), now), None);
        let later = now + Duration::from_secs(301);
        health.observe(
            key(MAX_TARGETS as u64),
            later,
            None,
            Some(Duration::from_millis(1)),
        );
        assert_eq!(health.state.lock().unwrap().targets.len(), 1);
    }
}
