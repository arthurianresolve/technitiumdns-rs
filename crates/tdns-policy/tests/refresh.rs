use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use serde::Deserialize;
use tdns_policy::refresh::{FeedCache, Fetch, RefreshOutcome};
use tdns_policy::{Action, FeedError, FeedFormat};

const BYTE_LIMIT: usize = 1024;
const OLD: u64 = 1_797_242_400;
const NEW: u64 = 1_797_246_000;

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let nonce = SystemTime::UNIX_EPOCH.elapsed().unwrap().as_nanos();
        let path =
            std::env::temp_dir().join(format!("tdns-policy-{name}-{}-{nonce}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Deserialize)]
struct Schedule {
    names: Vec<String>,
    a_initial: String,
    a_update: String,
    b_initial: String,
    variants: BTreeMap<String, Response>,
}

#[derive(Deserialize)]
struct Response {
    initial: u16,
    update: u16,
    body: Option<String>,
}

#[derive(Deserialize)]
struct Baseline {
    states: Vec<ReferenceState>,
}

#[derive(Deserialize)]
struct ReferenceState {
    backend: String,
    variant: String,
    stage: String,
    files: [ReferenceFile; 2],
    matched: Vec<ReferenceMatch>,
}

#[derive(Deserialize)]
struct ReferenceFile {
    digest: Option<String>,
    modified: Option<String>,
}

#[derive(Deserialize)]
struct ReferenceMatch {
    name: String,
    sources: Vec<char>,
}

fn at(seconds: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
}

fn digest(hex: &str) -> [u8; 32] {
    assert_eq!(hex.len(), 64);
    std::array::from_fn(|index| u8::from_str_radix(&hex[2 * index..2 * index + 2], 16).unwrap())
}

fn downloaded(bytes: &[u8], modified: u64) -> Fetch<'_> {
    Fetch::Downloaded {
        bytes,
        last_modified: Some(at(modified)),
    }
}

fn response(status: u16, bytes: &[u8], modified: u64) -> Fetch<'_> {
    match status {
        200 => downloaded(bytes, modified),
        304 => Fetch::NotModified,
        503 => Fetch::Failed,
        _ => panic!("unexpected fixture status {status}"),
    }
}

#[test]
fn q022_rejected_regex_updates_keep_the_ordered_rules_after_restart() {
    let scratch = Scratch::new("regex");
    let path = scratch.0.join("rules");
    let format = FeedFormat::AdvancedRegex(Action::Block);
    let mut feed = FeedCache::open(path.clone(), format, BYTE_LIMIT).unwrap();
    let original = b"# comment\n\t ^ADS[0-9]+\\.\n^ads";
    assert_eq!(
        feed.refresh(downloaded(original, OLD), at(OLD)).unwrap(),
        RefreshOutcome::Published
    );
    let saved = fs::read(&path).unwrap();
    let check = |feed: &FeedCache| {
        let rules = feed.published().unwrap().rules();
        assert_eq!(
            rules.find_pattern("AdS42.example", Action::Block),
            Some(r"^ADS[0-9]+\.")
        );
        assert_eq!(
            rules.find_pattern("ads.example", Action::Block),
            Some("^ads")
        );
        assert!(rules.find_pattern("ads.example", Action::Allow).is_none());
    };
    check(&feed);
    for (bytes, outcome) in [
        (
            b"# comment only\n".as_slice(),
            RefreshOutcome::NoUsableRules,
        ),
        (
            b"^new\n(?=example)".as_slice(),
            RefreshOutcome::Rejected(FeedError::InvalidPattern),
        ),
    ] {
        assert_eq!(
            feed.refresh(downloaded(bytes, NEW), at(NEW)).unwrap(),
            outcome
        );
        assert_eq!(fs::read(&path).unwrap(), saved);
        check(&feed);
    }
    let reopened = FeedCache::open(path, format, BYTE_LIMIT).unwrap();
    check(&reopened);
}

#[test]
fn q022_retains_only_the_affected_feed_and_replays_both_reference_formats() {
    let scratch = Scratch::new("matrix");
    let inputs: Schedule = serde_json::from_str(include_str!(
        "../../../evidence/s04/list-refresh-inputs.json"
    ))
    .unwrap();
    let reference: Baseline = serde_json::from_str(include_str!(
        "../../../evidence/s04/list-refresh-reference.json"
    ))
    .unwrap();
    let mut matched = 0;
    for (backend, format) in [
        ("core", FeedFormat::Core(Action::Block)),
        ("advanced", FeedFormat::AdvancedAdblock),
    ] {
        for (variant, statuses) in &inputs.variants {
            let paths =
                ['A', 'B'].map(|feed| scratch.0.join(format!("{backend}-{variant}-{feed}")));
            let [mut a, mut b] = paths
                .clone()
                .map(|path| FeedCache::open(path, format, BYTE_LIMIT).unwrap());
            let modified_body = match statuses.body.as_deref() {
                Some("initial") => inputs.b_initial.as_bytes(),
                Some(body) => body.as_bytes(),
                None => b"",
            };
            let retain_instead = matches!(variant.as_str(), "empty" | "invalid");
            for (stage, check) in [
                ("initial", NEW + 1),
                ("updated", NEW + 2),
                ("restart", NEW + 3),
            ] {
                let a_outcome = match stage {
                    "initial" => Some(
                        a.refresh(downloaded(inputs.a_initial.as_bytes(), OLD), at(check))
                            .unwrap(),
                    ),
                    "updated" => Some(
                        a.refresh(downloaded(inputs.a_update.as_bytes(), NEW), at(check))
                            .unwrap(),
                    ),
                    _ => None,
                };
                if let Some(outcome) = a_outcome {
                    assert_eq!(outcome, RefreshOutcome::Published);
                }
                match stage {
                    "initial" => {
                        let actual = b
                            .refresh(
                                response(statuses.initial, inputs.b_initial.as_bytes(), OLD),
                                at(check),
                            )
                            .unwrap();
                        assert_eq!(
                            actual,
                            if statuses.initial == 200 {
                                RefreshOutcome::Published
                            } else {
                                RefreshOutcome::FetchFailed
                            }
                        );
                    }
                    "updated" => {
                        let actual = b
                            .refresh(response(statuses.update, modified_body, NEW), at(check))
                            .unwrap();
                        let expected = match statuses.update {
                            _ if retain_instead => RefreshOutcome::NoUsableRules,
                            200 => RefreshOutcome::Published,
                            304 => RefreshOutcome::NotModified,
                            _ => RefreshOutcome::FetchFailed,
                        };
                        assert_eq!(actual, expected);
                    }
                    "restart" => {
                        [a, b] = paths
                            .clone()
                            .map(|path| FeedCache::open(path, format, BYTE_LIMIT).unwrap());
                    }
                    _ => unreachable!(),
                }
                let state = reference
                    .states
                    .iter()
                    .find(|state| {
                        state.backend == backend
                            && state.variant == *variant
                            && state.stage == stage
                    })
                    .unwrap();
                let b_baseline = if retain_instead && stage != "initial" {
                    reference
                        .states
                        .iter()
                        .find(|state| {
                            state.backend == backend
                                && state.variant == *variant
                                && state.stage == "initial"
                        })
                        .unwrap()
                } else {
                    state
                };
                for (writer, expected) in [(&a, &state.files[0]), (&b, &b_baseline.files[1])] {
                    assert_eq!(
                        writer.last_checked(),
                        (stage != "restart").then(|| at(check))
                    );
                    assert_eq!(
                        writer.published().map(|feed| feed.digest()),
                        expected.digest.as_deref().map(digest)
                    );
                    let modified = expected.modified.as_deref().map(|value| match value {
                        "2026-12-14T10:00:00.0000000Z" => at(OLD),
                        "2026-12-14T11:00:00.0000000Z" => at(NEW),
                        _ => panic!("unexpected fixture timestamp {value}"),
                    });
                    assert_eq!(
                        writer.published().and_then(|feed| feed.last_modified()),
                        modified
                    );
                }
                assert_eq!(state.matched.len(), inputs.names.len());
                for ((name, current), baseline_b) in inputs
                    .names
                    .iter()
                    .zip(&state.matched)
                    .zip(&b_baseline.matched)
                {
                    assert_eq!(name, &current.name);
                    assert_eq!(name, &baseline_b.name);
                    let sources: Vec<char> = [('A', &a), ('B', &b)]
                        .into_iter()
                        .filter_map(|(id, feed)| {
                            feed.published()?
                                .rules()
                                .find(name, Action::Block)
                                .map(|_| id)
                        })
                        .collect();
                    let expected: Vec<char> = current
                        .sources
                        .iter()
                        .copied()
                        .filter(|id| *id == 'A')
                        .chain(baseline_b.sources.iter().copied().filter(|id| *id == 'B'))
                        .collect();
                    assert_eq!(sources, expected, "{backend} {variant} {stage} {name}");
                }
                matched += 1;
            }
        }
    }
    assert_eq!(matched, reference.states.len());
}

#[test]
fn identical_downloads_reuse_rules_and_update_only_for_a_changed_validator() {
    let scratch = Scratch::new("identical");
    let path = scratch.0.join("list");
    let format = FeedFormat::Core(Action::Block);
    let mut feed = FeedCache::open(path.clone(), format, BYTE_LIMIT).unwrap();
    let body = b"first.example";
    assert_eq!(
        feed.refresh(downloaded(body, OLD), at(NEW)).unwrap(),
        RefreshOutcome::Published
    );
    let rules = Arc::clone(feed.published().unwrap().rules());
    let first = fs::read(&path).unwrap();
    assert_eq!(
        feed.refresh(downloaded(body, OLD), at(NEW + 1)).unwrap(),
        RefreshOutcome::Unchanged
    );
    assert_eq!(fs::read(&path).unwrap(), first);
    assert_eq!(
        feed.refresh(downloaded(body, NEW), at(NEW + 2)).unwrap(),
        RefreshOutcome::Published
    );
    assert!(Arc::ptr_eq(&rules, feed.published().unwrap().rules()));
    let restored = FeedCache::open(path, format, BYTE_LIMIT).unwrap();
    assert_eq!(restored.published().unwrap().last_modified(), Some(at(NEW)));
    assert_eq!(restored.published().unwrap().accepted_at(), at(NEW + 2));
    assert_eq!(restored.last_checked(), None);
}

#[test]
fn failed_replacement_keeps_the_published_rules_and_cleans_the_stage() {
    let scratch = Scratch::new("replace");
    let path = scratch.0.join("list");
    let moved = scratch.0.join("previous");
    let format = FeedFormat::Core(Action::Block);
    let mut feed = FeedCache::open(path.clone(), format, BYTE_LIMIT).unwrap();
    feed.refresh(downloaded(b"previous.example", OLD), at(NEW))
        .unwrap();
    let rules = Arc::clone(feed.published().unwrap().rules());
    fs::rename(&path, &moved).unwrap();
    fs::create_dir(&path).unwrap();
    assert!(
        feed.refresh(downloaded(b"new.example", NEW), at(NEW + 1))
            .is_err()
    );
    assert!(Arc::ptr_eq(&rules, feed.published().unwrap().rules()));
    assert_eq!(fs::read_dir(&scratch.0).unwrap().count(), 2);
    fs::remove_dir(&path).unwrap();
    fs::rename(moved, &path).unwrap();
    let restored = FeedCache::open(path, format, BYTE_LIMIT).unwrap();
    assert_eq!(
        restored
            .published()
            .unwrap()
            .rules()
            .find("previous.example", Action::Block),
        Some("previous.example")
    );
}

#[test]
fn cache_restore_detects_bad_data_and_rejected_fetches_leave_no_cache() {
    let scratch = Scratch::new("invalid");
    let path = scratch.0.join("list");
    let format = FeedFormat::Core(Action::Block);
    let mut feed = FeedCache::open(path.clone(), format, 16).unwrap();
    assert_eq!(
        feed.refresh(Fetch::NotModified, at(NEW)).unwrap(),
        RefreshOutcome::MissingCachedFeed
    );
    assert_eq!(
        feed.refresh(downloaded(&[b'a'; 17], OLD), at(NEW)).unwrap(),
        RefreshOutcome::Rejected(FeedError::TooLarge)
    );
    assert_eq!(
        feed.refresh(downloaded(&[0xff], OLD), at(NEW)).unwrap(),
        RefreshOutcome::Rejected(FeedError::InvalidUtf8)
    );
    assert_eq!(
        feed.refresh(downloaded(b"# comment", OLD), at(NEW))
            .unwrap(),
        RefreshOutcome::NoUsableRules
    );
    assert!(!path.exists());
    feed.refresh(downloaded(b"first.example", OLD), at(NEW))
        .unwrap();
    assert!(
        matches!(FeedCache::open(path.clone(), FeedFormat::AdvancedAdblock, 16), Err(error) if error.kind() == io::ErrorKind::InvalidData)
    );
    assert!(
        matches!(FeedCache::open(path.clone(), format, 5), Err(error) if error.kind() == io::ErrorKind::InvalidData)
    );
    let mut blob = fs::read(&path).unwrap();
    let mut bad_metadata = blob.clone();
    bad_metadata[17] ^= 1;
    fs::write(&path, bad_metadata).unwrap();
    assert!(
        matches!(FeedCache::open(path.clone(), format, 16), Err(error) if error.to_string() == "feed cache metadata checksum differs")
    );
    *blob.last_mut().unwrap() = b'x';
    fs::write(&path, blob).unwrap();
    assert!(
        matches!(FeedCache::open(path, format, 16), Err(error) if error.kind() == io::ErrorKind::InvalidData)
    );
}
