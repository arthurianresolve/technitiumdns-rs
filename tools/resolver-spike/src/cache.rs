use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;

use crate::adapter::{AnswerData, LookupAnswer};
use crate::worker::Key;

#[derive(Default)]
pub struct Clock(AtomicU64);

impl Clock {
    pub fn advance(&self, seconds: u64) {
        self.0.fetch_add(seconds, Ordering::Relaxed);
    }

    fn seconds(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Entry {
    #[serde(flatten)]
    pub data: AnswerData,
    pub generation: u64,
    pub expires_at: u64,
    pub stale_until: u64,
    pub retry_at: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Upstream,
    FreshCache,
    StaleCache,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Refresh {
    Started,
    Joined,
    Deferred,
    FailureBackoff,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Reply {
    #[serde(flatten)]
    pub data: AnswerData,
    pub ttl: u32,
    pub generation: Option<u64>,
    pub source: Source,
    pub refresh: Option<Refresh>,
}

impl Reply {
    pub fn upstream(answer: LookupAnswer, generation: Option<u64>) -> Self {
        Self {
            data: answer.data,
            ttl: answer.ttl,
            generation,
            source: Source::Upstream,
            refresh: None,
        }
    }
}

pub enum Hit {
    Fresh(Reply),
    Stale { reply: Reply, in_backoff: bool },
}

/// A bounded cache of A and negative responses for the isolated resolver trial.
pub struct Cache {
    clock: Arc<Clock>,
    capacity: NonZeroUsize,
    stale_window: u64,
    retry_delay: u64,
    next_generation: u64,
    entries: HashMap<Key, Entry>,
}

impl Cache {
    pub fn new(
        clock: Arc<Clock>,
        capacity: NonZeroUsize,
        stale_window: u64,
        retry_delay: u64,
    ) -> Self {
        Self {
            clock,
            capacity,
            stale_window,
            retry_delay,
            next_generation: 1,
            entries: HashMap::new(),
        }
    }

    pub fn read(&mut self, key: &Key) -> Option<Hit> {
        let now = self.clock.seconds();
        let entry = self.entries.get(key)?;
        if now >= entry.stale_until {
            self.entries.remove(key);
            return None;
        }
        let base = Reply {
            data: entry.data.clone(),
            ttl: 30,
            generation: Some(entry.generation),
            source: Source::StaleCache,
            refresh: None,
        };
        if now < entry.expires_at {
            let ttl = u32::try_from(entry.expires_at - now)
                .expect("fresh lifetime is capped by the received TTL");
            Some(Hit::Fresh(Reply {
                ttl,
                source: Source::FreshCache,
                ..base
            }))
        } else {
            let retry_remaining = entry.retry_at.saturating_sub(now);
            Some(Hit::Stale {
                reply: if retry_remaining > 0 {
                    Reply {
                        ttl: u32::try_from(retry_remaining).unwrap_or(u32::MAX),
                        ..base
                    }
                } else {
                    base
                },
                in_backoff: retry_remaining > 0,
            })
        }
    }

    pub fn get(&self, key: &Key) -> Option<Entry> {
        self.entries.get(key).cloned()
    }

    pub fn publish(&mut self, key: &Key, answer: &LookupAnswer) -> Option<u64> {
        if answer.ttl == 0 {
            self.entries.remove(key);
            return None;
        }
        let now = self.clock.seconds();
        self.entries.retain(|_, entry| entry.stale_until > now);
        if self.entries.len() >= self.capacity.get()
            && !self.entries.contains_key(key)
            && let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.generation)
                .map(|(key, _)| key.clone())
        {
            self.entries.remove(&oldest);
        }
        let generation = self.next_generation;
        self.next_generation += 1;
        let expires_at = now.saturating_add(u64::from(answer.ttl));
        self.entries.insert(
            key.clone(),
            Entry {
                data: answer.data.clone(),
                generation,
                expires_at,
                stale_until: expires_at.saturating_add(self.stale_window),
                retry_at: 0,
            },
        );
        Some(generation)
    }

    pub fn refresh_failed(&mut self, key: &Key) {
        if let Some(entry) = self.entries.get_mut(key) {
            entry.retry_at = self.clock.seconds().saturating_add(self.retry_delay);
        }
    }
}
