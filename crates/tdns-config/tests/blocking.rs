use std::io;
use std::net::Ipv6Addr;
use std::time::Duration;

use tdns_config::blocking::{
    BlockingConfig, BlockingResponse, FeedAction, FeedFormat, ListenerEndpoint,
};

const CORE: &[u8] =
    br#"{"cache_directory":"feeds","feeds":[{"id":"core","url":"https://list.example/rules"}]}"#;

#[test]
fn reads_existing_core_defaults_and_enforces_the_byte_limit() {
    let mut document = CORE.to_vec();
    document.resize(128 * 1024, b' ');
    let config = BlockingConfig::read(document.as_slice()).unwrap();

    assert_eq!(config.cache_directory.to_str(), Some("feeds"));
    assert_eq!(config.server_name, "localhost");
    assert_eq!(config.ttl, 30);
    assert_eq!(config.interval, Duration::from_secs(86_400));
    assert_eq!(
        config.clients,
        ["127.0.0.0/8".parse().unwrap(), "::1/128".parse().unwrap()]
    );
    assert!(!config.reporting);
    assert!(config.advanced.is_none());
    assert!(config.feeds[0].format == FeedFormat::Core(FeedAction::Block));

    document.push(b' ');
    assert_error(&document, "blocking configuration exceeds 128 KiB");
}

#[test]
fn binds_advanced_feeds_and_normalizes_the_selection_keys() {
    let config = BlockingConfig::read(
        br#"{
          "cache_directory":"feeds",
          "feeds":[{"id":"list","url":"https://list.example/rules","format":"advanced_hosts"}],
          "advanced":{
            "groups":[{
              "name":"selected",
              "response":{"kind":"addresses","ipv6":["2001:db8::7"]},
              "feeds":[{"id":"list","response":{"kind":"addresses","ipv4":["192.0.2.7"]}}]
            }],
            "listeners":[{"endpoint":{"host":"DNS.example","port":853},"group":"selected"}],
            "networks":[{"network":"192.0.2.22/24","group":"selected"}]
          }
        }"#
        .as_slice(),
    )
    .unwrap();
    let advanced = config.advanced.unwrap();
    assert_eq!(advanced.networks, [("192.0.2.0/24".parse().unwrap(), 0)]);
    let (listener, group) = &advanced.listeners[0];
    assert_eq!(*group, 0);
    assert!(matches!(listener, ListenerEndpoint::Host {host, port: 853} if host == "dns.example"));
    let group = &advanced.groups[0];
    assert!(group.enabled);
    assert!(!group.reporting);
    let feed = &group.feeds[0];
    assert_eq!(feed.id, "list");
    let Some(BlockingResponse::Addresses { ipv4, ipv6 }) = &feed.response else {
        panic!("address override missing");
    };
    assert_eq!(ipv4, &[std::net::Ipv4Addr::new(192, 0, 2, 7)]);
    assert_eq!(ipv6, &["2001:db8::7".parse::<Ipv6Addr>().unwrap()]);
}

#[test]
fn rejects_alias_prefixes_and_unknown_feed_references() {
    assert_error(
        br#"{
          "cache_directory":"feeds",
          "advanced":{
            "groups":[{"name":"selected"}],
            "networks":[
              {"network":"192.0.2.0/24","group":"selected"},
              {"network":"192.0.2.22/24","group":"selected"}
            ]
          }
        }"#,
        "duplicate Advanced Blocking network",
    );
    assert_error(
        br#"{
          "cache_directory":"feeds",
          "advanced":{"groups":[{"name":"selected","feeds":[{"id":"missing"}]}]}
        }"#,
        "Advanced Blocking group references an unknown or core feed",
    );
}

#[test]
fn rejects_unknown_fields_with_a_redacted_parse_error() {
    let error = BlockingConfig::read(
        br#"{"cache_directory":"feeds","unexpected-secret-field":"synthetic-private-value"}"#
            .as_slice(),
    )
    .err()
    .expect("unknown field was accepted");
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    let text = error.to_string();
    assert!(text.starts_with("invalid blocking configuration at line 1 column "));
    assert!(!text.contains("unexpected-secret-field"));
    assert!(!text.contains("synthetic-private-value"));
}

fn assert_error(document: &[u8], expected: &str) {
    let error = BlockingConfig::read(document)
        .err()
        .expect("invalid blocking configuration was accepted");
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(error.to_string(), expected);
}
