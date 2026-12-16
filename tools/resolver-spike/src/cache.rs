use std::collections::HashMap;
use std::io;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;

use crate::adapter::{AnswerData, LookupAnswer};
use crate::worker::Key;

#[cfg_attr(not(feature = "validation"), derive(Default))]
pub struct Clock {
    elapsed: AtomicU64,
    #[cfg(feature = "validation")]
    unix_start: i64,
}

#[cfg(feature = "validation")]
impl Default for Clock {
    fn default() -> Self {
        Self {
            elapsed: AtomicU64::default(),
            unix_start: time::OffsetDateTime::now_utc().unix_timestamp(),
        }
    }
}

impl Clock {
    pub fn advance(&self, seconds: u64) {
        self.elapsed.fetch_add(seconds, Ordering::Relaxed);
    }

    fn seconds(&self) -> u64 {
        self.elapsed.load(Ordering::Relaxed)
    }

    #[cfg(feature = "validation")]
    pub fn signature_now(&self) -> u32 {
        let simulated = self
            .unix_start
            .saturating_add(i64::try_from(self.seconds()).unwrap_or(i64::MAX));
        simulated.max(time::OffsetDateTime::now_utc().unix_timestamp()) as u32
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Entry {
    #[serde(flatten)]
    pub data: AnswerData,
    pub generation: u64,
    #[serde(skip)]
    pub original_ttl: u32,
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
        let Some(limit) = self
            .ttl_limit(&entry.data)
            .filter(|_| now < entry.stale_until)
        else {
            self.entries.remove(key);
            return None;
        };
        let base = Reply {
            data: entry.data.clone(),
            ttl: 30.min(limit),
            generation: Some(entry.generation),
            source: Source::StaleCache,
            refresh: None,
        };
        if now < entry.expires_at {
            let ttl = u32::try_from(entry.expires_at - now)
                .expect("fresh lifetime is capped by the received TTL");
            Some(Hit::Fresh(Reply {
                ttl: ttl.min(limit),
                source: Source::FreshCache,
                ..base
            }))
        } else {
            let retry_remaining = entry.retry_at.saturating_sub(now);
            Some(Hit::Stale {
                reply: if retry_remaining > 0 {
                    Reply {
                        ttl: u32::try_from(retry_remaining)
                            .unwrap_or(u32::MAX)
                            .min(limit),
                        ..base
                    }
                } else {
                    base
                },
                in_backoff: retry_remaining > 0,
            })
        }
    }

    pub fn may_prefetch(&self, key: &Key, minimum: u32) -> bool {
        self.entries.get(key).is_some_and(|entry| {
            entry.original_ttl >= minimum
                && entry.data.address().is_some()
                && self.clock.seconds() >= entry.retry_at
        })
    }

    pub fn get(&self, key: &Key) -> Option<Entry> {
        self.entries.get(key).cloned()
    }

    pub fn publish(&mut self, key: &Key, answer: &mut LookupAnswer) -> io::Result<Option<u64>> {
        let original_ttl = answer.ttl;
        let limit = self.ttl_limit(&answer.data).ok_or_else(|| {
            io::Error::other("validated signature expired before cache publication")
        })?;
        answer.ttl = answer.ttl.min(limit);
        if answer.ttl == 0 {
            self.entries.remove(key);
            return Ok(None);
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
                original_ttl,
                generation,
                expires_at,
                stale_until: expires_at.saturating_add(self.stale_window),
                retry_at: 0,
            },
        );
        Ok(Some(generation))
    }

    pub fn refresh_failed(&mut self, key: &Key) {
        if let Some(entry) = self.entries.get_mut(key) {
            entry.retry_at = self.clock.seconds().saturating_add(self.retry_delay);
        }
    }

    fn ttl_limit(&self, data: &AnswerData) -> Option<u32> {
        match data {
            #[cfg(feature = "validation")]
            AnswerData::AuthenticatedAddress { authentication, .. } => {
                authentication.remaining_at(self.clock.signature_now())
            }
            _ => Some(u32::MAX),
        }
    }
}
