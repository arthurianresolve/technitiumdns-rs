use std::collections::BTreeMap;
use tdns_policy::{Action, DomainFeed, FeedError, FeedFormat};

#[derive(serde::Deserialize)]
struct Inputs {
    case: String,
    variants: BTreeMap<String, String>,
    queries: Vec<String>,
}

#[derive(serde::Deserialize)]
struct Reference {
    variants: Vec<Variant>,
}

#[derive(serde::Deserialize)]
struct Variant {
    case_id: String,
    variant: String,
    core: ExpectedQueues,
    advanced_plain: ExpectedQueues,
    advanced_adblock: ExpectedQueues,
    observations: Vec<Observation>,
}

#[derive(serde::Deserialize)]
struct ExpectedQueues {
    #[serde(default)]
    allowed: Vec<Box<str>>,
    blocked: Vec<Box<str>>,
}

#[derive(serde::Deserialize)]
struct Observation {
    name: String,
    core_allowed: bool,
    core_blocked: bool,
    plain_blocked: Option<String>,
    adblock_allowed: Option<String>,
    adblock_blocked: Option<String>,
}

#[test]
fn q022_replays_original_list_parsing_and_membership() {
    let inputs: Inputs =
        serde_json::from_str(include_str!("../../../evidence/s04/list-inputs.json")).unwrap();
    let reference: Reference = serde_json::from_str(include_str!(
        "../../../evidence/s04/list-parser-reference.json"
    ))
    .unwrap();
    let mut feeds = inputs.variants;
    for variant in reference.variants {
        assert_eq!(variant.case_id, inputs.case);
        let input = feeds.remove(&variant.variant).unwrap();
        let [core, plain, adblock] = [
            (FeedFormat::Core(Action::Block), &variant.core),
            (
                FeedFormat::AdvancedHosts(Action::Block),
                &variant.advanced_plain,
            ),
            (FeedFormat::AdvancedAdblock, &variant.advanced_adblock),
        ]
        .map(|(format, expected)| {
            let feed = DomainFeed::parse(input.as_bytes(), format, input.len()).unwrap();
            assert_eq!(
                feed.allowed(),
                expected.allowed,
                "{} {format:?}",
                variant.variant
            );
            assert_eq!(
                feed.blocked(),
                expected.blocked,
                "{} {format:?}",
                variant.variant
            );
            feed.into_zones()
        });
        assert_eq!(variant.observations.len(), inputs.queries.len());
        for (observation, query) in variant.observations.iter().zip(&inputs.queries) {
            assert_eq!(&observation.name, query);
            let core_allowed = core.find(query, Action::Allow).is_some();
            let core_blocked = core.find(query, Action::Block).is_some();
            assert_eq!(
                (core_allowed, core_blocked),
                (observation.core_allowed, observation.core_blocked),
                "core membership for {} {query}",
                variant.variant
            );
            assert_eq!(
                plain.find(query, Action::Block),
                observation.plain_blocked.as_deref(),
                "advanced plain membership for {} {query}",
                variant.variant
            );
            assert_eq!(
                adblock.find(query, Action::Allow),
                observation.adblock_allowed.as_deref(),
                "advanced allow membership for {} {query}",
                variant.variant
            );
            assert_eq!(
                adblock.find(query, Action::Block),
                observation.adblock_blocked.as_deref(),
                "advanced block membership for {} {query}",
                variant.variant
            );
        }
    }
    assert!(feeds.is_empty());
}

#[test]
fn rejects_oversized_and_invalid_utf8_feeds_before_publication() {
    let format = FeedFormat::Core(Action::Block);
    assert!(matches!(
        DomainFeed::parse(b"valid.example", format, 5),
        Err(FeedError::TooLarge)
    ));
    assert!(matches!(
        DomainFeed::parse(b"valid.example\n\xff", format, 100),
        Err(FeedError::InvalidUtf8)
    ));
}

#[test]
fn allow_feeds_invert_adblock_exception_and_match_whole_labels() {
    let input = b"example.com\n@@||deny.example.com^\n@@||child.deny.example.com^\n";
    let zones = DomainFeed::parse(input, FeedFormat::Core(Action::Allow), input.len())
        .unwrap()
        .into_zones();
    assert_eq!(
        zones.find("example.com", Action::Allow),
        Some("example.com")
    );
    assert_eq!(zones.find("notexample.com", Action::Allow), None);
    assert_eq!(
        zones.find("leaf.child.deny.example.com", Action::Block),
        Some("child.deny.example.com")
    );
}
