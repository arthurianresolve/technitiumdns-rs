//! Shared Q022 expectations for the policy cache and live daemon tests.

use std::collections::BTreeMap;

use serde::Deserialize;

#[derive(Deserialize)]
pub struct Schedule {
    pub names: Vec<String>,
    pub a_initial: String,
    pub a_update: String,
    pub b_initial: String,
    pub variants: BTreeMap<String, Variant>,
}

#[derive(Clone, Deserialize)]
pub struct Variant {
    pub initial: u16,
    pub update: u16,
    pub body: Option<String>,
}

#[derive(Deserialize)]
struct Reference {
    states: Vec<State>,
}

#[derive(Deserialize)]
pub struct State {
    pub backend: String,
    pub variant: String,
    pub stage: String,
    pub files: [Feed; 2],
    pub matched: Vec<Marker>,
}

#[derive(Deserialize)]
pub struct Feed {
    pub feed: char,
    pub digest: Option<String>,
    pub modified: Option<String>,
}

#[derive(Deserialize)]
pub struct Marker {
    pub name: String,
    pub sources: Vec<char>,
}

const OLD_B: &str = "3e4f31e15b57cc76518cc0bfaf9c6d79b3574fa95cc6deb51e07abb96c17a80e";
const EMPTY_B: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const INVALID_B: &str = "633d7f727d16bd66fe0206bd15558715bb436deaf5cd1cbf278302ceedd34fdb";
const OLD_TIME: &str = "2026-12-14T10:00:00.0000000Z";
const UPDATE_TIME: &str = "2026-12-14T11:00:00.0000000Z";

/// Check the original before applying the reviewed difference to B alone.
/// A changed original, including adoption of last-valid retention, needs review.
fn candidate_state(mut state: State) -> State {
    let replacement = match state.variant.as_str() {
        "empty" => EMPTY_B,
        "invalid" => INVALID_B,
        _ => return state,
    };
    let initial = state.stage == "initial";
    let b = &mut state.files[1];
    let digest = if initial { OLD_B } else { replacement };
    let modified = if initial { OLD_TIME } else { UPDATE_TIME };
    assert_eq!(b.feed, 'B');
    assert_eq!(b.digest.as_deref(), Some(digest), "reference B digest");
    assert_eq!(b.modified.as_deref(), Some(modified), "reference B time");
    for marker in &mut state.matched {
        let retained = matches!(
            marker.name.as_str(),
            "b-old.lab.example.com" | "child.b-old.lab.example.com" | "shared.lab.example.com"
        );
        assert_eq!(
            marker.sources.contains(&'B'),
            initial && retained,
            "reference B membership for {}",
            marker.name
        );
        if !initial && retained {
            marker.sources.push('B');
        }
    }
    b.digest = Some(OLD_B.to_owned());
    b.modified = Some(OLD_TIME.to_owned());
    state
}

pub fn load() -> (Schedule, Vec<State>) {
    let inputs = include_str!("../../evidence/s04/list-refresh-inputs.json");
    let baseline = include_str!("../../evidence/s04/list-refresh-reference.json");
    let inputs: Schedule = serde_json::from_str(inputs).unwrap();
    let reference: Reference = serde_json::from_str(baseline).unwrap();
    assert_eq!(reference.states.len(), 42);
    for state in &reference.states {
        let names = state.matched.iter().map(|marker| &marker.name);
        assert!(names.eq(&inputs.names));
    }
    let states = reference.states.into_iter().map(candidate_state).collect();
    (inputs, states)
}
