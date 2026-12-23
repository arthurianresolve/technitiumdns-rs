//! Validated lifecycle policy for one encrypted upstream.

use std::time::Duration;

use serde::{Deserialize, Deserializer};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize)]
#[serde(try_from = "RawSettings")]
pub struct ConnectionPoolSettings {
    max_connections: usize,
    max_idle: usize,
    idle_timeout: Duration,
    max_age: Duration,
}

impl Default for ConnectionPoolSettings {
    fn default() -> Self {
        Self {
            max_connections: 64,
            max_idle: 16,
            idle_timeout: Duration::from_secs(10),
            max_age: Duration::from_secs(60),
        }
    }
}

impl ConnectionPoolSettings {
    pub fn new(
        max_connections: usize,
        max_idle: usize,
        idle_timeout: Duration,
        max_age: Duration,
    ) -> Result<Self, &'static str> {
        if !(1..=256).contains(&max_connections) {
            return Err("upstream maxConnections must be between 1 and 256");
        }
        if max_idle > 64 || max_idle > max_connections {
            return Err("upstream maxIdle must not exceed 64 or maxConnections");
        }
        let durations = Duration::from_millis(1)..=Duration::from_secs(86400);
        if !durations.contains(&idle_timeout) || !durations.contains(&max_age) {
            return Err("upstream idleTimeoutMs and maxAgeMs must be between 1 and 86400000");
        }
        Ok(Self {
            max_connections,
            max_idle,
            idle_timeout,
            max_age,
        })
    }

    pub fn max_connections(self) -> usize {
        self.max_connections
    }
    pub fn max_idle(self) -> usize {
        self.max_idle
    }
    pub fn idle_timeout(self) -> Duration {
        self.idle_timeout
    }
    pub fn max_age(self) -> Duration {
        self.max_age
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
struct RawSettings {
    #[serde(alias = "max_connections")]
    max_connections: usize,
    #[serde(alias = "max_idle", default, deserialize_with = "idle_limit")]
    max_idle: Option<usize>,
    #[serde(alias = "idle_timeout_ms")]
    idle_timeout_ms: u64,
    #[serde(alias = "max_age_ms")]
    max_age_ms: u64,
}

impl Default for RawSettings {
    fn default() -> Self {
        Self {
            max_connections: 64,
            max_idle: None,
            idle_timeout_ms: 10000,
            max_age_ms: 60000,
        }
    }
}

impl TryFrom<RawSettings> for ConnectionPoolSettings {
    type Error = &'static str;
    fn try_from(raw: RawSettings) -> Result<Self, Self::Error> {
        Self::new(
            raw.max_connections,
            raw.max_idle.unwrap_or(16.min(raw.max_connections)),
            Duration::from_millis(raw.idle_timeout_ms),
            Duration::from_millis(raw.max_age_ms),
        )
    }
}

fn idle_limit<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<usize>, D::Error> {
    usize::deserialize(deserializer).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn s03_pool_lifecycle_001_settings_validate_independent_limits_and_duration_bounds() {
        for raw in [
            "{}",
            r#"{"maxConnections":64,"maxIdle":16,"idleTimeoutMs":10000,"maxAgeMs":60000}"#,
        ] {
            let settings: ConnectionPoolSettings = serde_json::from_str(raw).unwrap();
            assert_eq!(settings, ConnectionPoolSettings::default());
        }
        for raw in [
            r#"{"maxConnections":0}"#,
            r#"{"maxConnections":257}"#,
            r#"{"maxIdle":65}"#,
            r#"{"maxConnections":1,"maxIdle":2}"#,
            r#"{"idleTimeoutMs":0}"#,
            r#"{"maxAgeMs":0}"#,
            r#"{"idleTimeoutMs":86400001}"#,
            r#"{"maxAgeMs":86400001}"#,
            r#"{"idleTimeoutMs":-1}"#,
            r#"{"maxAgeMs":"60"}"#,
            r#"{"maxConnetions":1}"#,
            r#"{"maxConnections":1,"max_connections":1}"#,
            r#"{"maxIdle":null}"#,
        ] {
            assert!(
                serde_json::from_str::<ConnectionPoolSettings>(raw).is_err(),
                "{raw}"
            );
        }
        let one: ConnectionPoolSettings = serde_json::from_str(r#"{"maxConnections":1}"#).unwrap();
        assert_eq!(one.max_idle(), 1);
        for raw in [
            r#"{"maxConnections":1,"maxIdle":0,"idleTimeoutMs":1,"maxAgeMs":86400000}"#,
            r#"{"max_connections":256,"max_idle":64,"idle_timeout_ms":86400000,"max_age_ms":1}"#,
        ] {
            assert!(
                serde_json::from_str::<ConnectionPoolSettings>(raw).is_ok(),
                "{raw}"
            );
        }
    }
}
