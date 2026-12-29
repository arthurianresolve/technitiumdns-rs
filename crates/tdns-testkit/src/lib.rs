use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub mod dns_fixtures;

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "operation", rename_all = "lowercase", deny_unknown_fields)]
pub enum TtlInput {
    Parse { id: String, input: String },
    Format { id: String, input: u32 },
}

impl TtlInput {
    pub fn id(&self) -> &str {
        match self {
            Self::Parse { id, .. } | Self::Format { id, .. } => id,
        }
    }

    fn accepts(&self, outcome: &TtlOutcome) -> bool {
        matches!(
            (self, outcome),
            (
                Self::Parse { .. },
                TtlOutcome::Seconds { .. } | TtlOutcome::Error { .. }
            ) | (Self::Format { .. }, TtlOutcome::Text { .. })
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub enum TtlError {
    #[serde(rename = "System.FormatException")]
    Format,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum TtlOutcome {
    Seconds { id: String, seconds: u32 },
    Text { id: String, text: String },
    Error { id: String, error: TtlError },
}

impl TtlOutcome {
    pub fn id(&self) -> &str {
        match self {
            Self::Seconds { id, .. } | Self::Text { id, .. } | Self::Error { id, .. } => id,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReplayError {
    Digest(&'static str),
    Json { line: usize, diagnostic: String },
    Empty,
    Missing(String),
    Unexpected(String),
    Duplicate(String),
    OutcomeKind(String),
    Difference { id: String, field: &'static str },
}

impl fmt::Display for ReplayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Digest(name) => write!(f, "{name} SHA-256 mismatch"),
            Self::Json { line, diagnostic } => write!(f, "invalid line {line}: {diagnostic}"),
            Self::Empty => write!(f, "empty case set"),
            Self::Missing(id) => write!(f, "{id}: missing case"),
            Self::Unexpected(id) => write!(f, "{id}: unexpected case"),
            Self::Duplicate(id) => write!(f, "{id}: duplicate case"),
            Self::OutcomeKind(id) => write!(f, "{id}: outcome incompatible with operation"),
            Self::Difference { id, field } => write!(f, "{id}: {field} differs"),
        }
    }
}

impl std::error::Error for ReplayError {}

pub struct TtlBaseline {
    inputs: Vec<TtlInput>,
    expected: BTreeMap<String, TtlOutcome>,
}

impl TtlBaseline {
    /// Verify supplied digests, case IDs and outcome kinds. Caller owns review.
    pub fn load(
        seeds: &[u8],
        expected: &[u8],
        seed_digest: &str,
        expected_digest: &str,
    ) -> Result<Self, ReplayError> {
        check_digest("seeds", seeds, seed_digest)?;
        check_digest("expected", expected, expected_digest)?;
        let inputs = jsonl::<TtlInput>(seeds)?;
        let mut ids = BTreeSet::new();
        for case in &inputs {
            if !ids.insert(case.id()) {
                return Err(ReplayError::Duplicate(case.id().into()));
            }
        }
        let expected = validate_outcomes(&inputs, expected)?;
        Ok(Self { inputs, expected })
    }

    pub fn inputs(&self) -> &[TtlInput] {
        &self.inputs
    }

    /// Compare exact outcomes by case ID; reject missing, extra or duplicate IDs.
    pub fn compare(&self, observed: &[u8]) -> Result<usize, ReplayError> {
        let observed = validate_outcomes(&self.inputs, observed)?;
        for case in &self.inputs {
            let id = case.id();
            let expected = &self.expected[id];
            if expected != &observed[id] {
                let field = match expected {
                    TtlOutcome::Seconds { .. } => "seconds",
                    TtlOutcome::Text { .. } => "text",
                    TtlOutcome::Error { .. } => "error",
                };
                return Err(ReplayError::Difference {
                    id: id.into(),
                    field,
                });
            }
        }
        Ok(self.inputs.len())
    }
}

fn check_digest(label: &'static str, bytes: &[u8], expected: &str) -> Result<(), ReplayError> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut actual = [0; 64];
    for (byte, pair) in Sha256::digest(bytes)
        .iter()
        .zip(actual.as_chunks_mut::<2>().0)
    {
        pair[0] = HEX[usize::from(byte >> 4)];
        pair[1] = HEX[usize::from(byte & 0x0f)];
    }
    if actual != expected.as_bytes() {
        return Err(ReplayError::Digest(label));
    }
    Ok(())
}

fn jsonl<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<Vec<T>, ReplayError> {
    if bytes.is_empty() {
        return Err(ReplayError::Empty);
    }
    bytes
        .strip_suffix(b"\n")
        .unwrap_or(bytes)
        .split(|&byte| byte == b'\n')
        .enumerate()
        .map(|(index, line)| {
            serde_json::from_slice(line).map_err(|error| ReplayError::Json {
                line: index + 1,
                diagnostic: error.to_string(),
            })
        })
        .collect()
}

fn validate_outcomes(
    inputs: &[TtlInput],
    bytes: &[u8],
) -> Result<BTreeMap<String, TtlOutcome>, ReplayError> {
    let by_id: BTreeMap<_, _> = inputs.iter().map(|case| (case.id(), case)).collect();
    let mut results = BTreeMap::new();
    for row in jsonl::<TtlOutcome>(bytes)? {
        let id = row.id().to_owned();
        let case = by_id
            .get(id.as_str())
            .ok_or_else(|| ReplayError::Unexpected(id.clone()))?;
        if !case.accepts(&row) {
            return Err(ReplayError::OutcomeKind(id));
        }
        if results.insert(id.clone(), row).is_some() {
            return Err(ReplayError::Duplicate(id));
        }
    }
    for case in inputs {
        if !results.contains_key(case.id()) {
            return Err(ReplayError::Missing(case.id().into()));
        }
    }
    Ok(results)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "window", rename_all = "snake_case", deny_unknown_fields)]
pub enum CallObservation {
    Complete { calls: u64 },
    Interrupted { calls: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZeroCallVerdict {
    Match,
    CallsObserved(u64),
    Incomplete,
    Missing,
}

/// Only a complete zero matches; any observed call disproves zero.
pub fn compare_zero_calls(observed: Option<CallObservation>) -> ZeroCallVerdict {
    use CallObservation::{Complete, Interrupted};
    match observed {
        Some(Complete { calls: 0 }) => ZeroCallVerdict::Match,
        Some(Interrupted { calls: 0 }) => ZeroCallVerdict::Incomplete,
        Some(Complete { calls } | Interrupted { calls }) => ZeroCallVerdict::CallsObserved(calls),
        None => ZeroCallVerdict::Missing,
    }
}

/// S00 expectations and seeds reviewed together on 2026-12-15.
pub fn reviewed_ttl_baseline() -> Result<TtlBaseline, ReplayError> {
    TtlBaseline::load(
        include_bytes!("../../../technitiumdns-rs/Technitium-Rust-TTL-Inputs.jsonl"),
        include_bytes!("../../../evidence/s00/review-2026-12-15/ttl-expected.jsonl"),
        "9bb3bcd56de31ec203bbcbc5804c328196ed2aefc713014fc8f505ad96e0ff1c",
        "15947a45075f814465dc214849a0a0d871c56d3e911ea8091edb5c59882109e1",
    )
}
