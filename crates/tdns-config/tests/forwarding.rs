use tdns_config::forwarding::{ForwardingConfig, ImportError, Protocol};

const EMPTY: &[u8] = br#"{"networkGroupMap":{},"groups":[]}"#;

#[test]
fn reads_legacy_domain_tokens_and_forwarder_defaults() {
    let document = br#"{
      "networkGroupMap":{"127.0.0.42/8":"primary","[::]/0":"primary","::1":"unknown"},
      "forwarders":[
        {"name":"default","forwarderAddresses":["192.0.2.1"]},
        {"name":"secure","forwarderProtocol":2,"dnssecValidation":false,"forwarderAddresses":["192.0.2.2"]}
      ],
      "groups":[{"name":"primary","forwardings":[{
         "domains":[1e1,1E1,1.50,-0,null,true,false,"\u0045XAMPLE.test"],
         "forwarders":["secure","default","secure"]
      }]}]
    }"#;
    let config = ForwardingConfig::read(document.as_slice()).unwrap();
    assert_eq!(config.app_preference, 200);
    assert!(config.enabled);
    assert!(config.groups[0].enabled);
    assert_eq!(config.forwarders[0].protocol, Protocol::Udp);
    assert!(config.forwarders[0].validate_dnssec);
    assert_eq!(config.forwarders[1].protocol, Protocol::Tls);
    assert!(!config.forwarders[1].validate_dnssec);
    assert_eq!(
        config.networks,
        [
            ("127.0.0.0/8".parse().unwrap(), Some(0)),
            ("::/0".parse().unwrap(), Some(0)),
            ("::1/128".parse().unwrap(), None),
        ]
    );
    let rule = &config.groups[0].rules[0];
    assert_eq!(
        rule.domains,
        [
            "1e1",
            "1E1",
            "1.50",
            "-0",
            "",
            "True",
            "False",
            "EXAMPLE.test"
        ]
    );
    assert_eq!(rule.forwarders, [1, 0, 1]);
}

#[test]
fn rejects_alias_and_repeated_network_keys() {
    for (first, second) in [
        ("127.0.0.0/8", "127.0.0.1/8"),
        ("[::]/0", "::/0"),
        ("::1", "::1"),
    ] {
        let document =
            format!(r#"{{"networkGroupMap":{{"{first}":"a","{second}":"b"}},"groups":[]}}"#);
        assert!(matches!(
            ForwardingConfig::read(document.as_bytes()),
            Err(ImportError::InvalidConfig("duplicate forwarding network"))
        ));
    }
}

#[test]
fn bounds_reads_and_reference_expansion() {
    let mut document = EMPTY.to_vec();
    document.resize(128 * 1024, b' ');
    assert!(ForwardingConfig::read(document.as_slice()).is_ok());
    document.push(b' ');
    assert!(matches!(
        ForwardingConfig::read(document.as_slice()),
        Err(ImportError::InvalidConfig(
            "forwarding configuration exceeds 128 KiB"
        ))
    ));

    let endpoints = ["\"192.0.2.1:53\""; 4_000].join(",");
    let names = ["\"large\""; 32].join(",");
    let document = format!(
        r#"{{
      "networkGroupMap":{{"127.0.0.0/8":"primary"}},
      "forwarders":[{{"name":"large","forwarderAddresses":[{endpoints}]}}],
      "groups":[{{"name":"primary","forwardings":[{{"domains":["*"],"forwarders":[{names}]}}]}}]
    }}"#
    );
    assert!(document.len() < 128 * 1024);
    assert!(matches!(
        ForwardingConfig::read(document.as_bytes()),
        Err(ImportError::InvalidConfig(
            "expanded forwarding targets exceed 4 MiB"
        ))
    ));
}

#[test]
fn rejects_referenced_proxies_without_logging_their_values() {
    let document = br#"{
      "networkGroupMap":{"127.0.0.0/8":"primary"},
      "forwarders":[{"name":"proxied","proxy":"synthetic-private-value","forwarderAddresses":["192.0.2.1"]}],
      "groups":[{"name":"primary","forwardings":[{"domains":["*"],"forwarders":["proxied"]}]}]
    }"#;
    let error = ForwardingConfig::read(document.as_slice()).err().unwrap();
    assert!(matches!(
        error,
        ImportError::InvalidConfig("proxy-backed forwarders are not supported")
    ));
    assert!(!format!("{error:?} {error}").contains("synthetic-private-value"));
}

#[test]
fn s03_pool_lifecycle_001_named_upstream_settings_are_validated_without_silent_fallback() {
    use serde_json::json;
    for protocol in ["tls", "https"] {
        let input = json!({"networkGroupMap":{},"groups":[],"forwarders":[{
            "name":"configured","forwarderProtocol":protocol,"forwarderAddresses":["192.0.2.1"],
            "connectionPool":{"maxConnections":1,"idleTimeoutMs":50,"maxAgeMs":1000}
        }]});
        let config =
            ForwardingConfig::read(serde_json::to_vec(&input).unwrap().as_slice()).unwrap();
        let settings = config.forwarders[0].connection_pool.unwrap();
        assert_eq!(settings.max_connections(), 1);
        assert_eq!(settings.max_idle(), 1);
        assert_eq!(
            settings.idle_timeout(),
            std::time::Duration::from_millis(50)
        );
    }
    for (protocol, settings) in [
        ("udp", json!({})),
        ("tcp", json!({})),
        ("quic", json!({})),
        ("tls", json!({"maxIdle":65})),
        ("https", json!({"maxConnections":0})),
        ("tls", json!({"maxConnetions":1})),
        ("https", json!(12)),
    ] {
        let input = json!({"networkGroupMap":{},"groups":[],"forwarders":[{
            "name":"invalid","forwarderProtocol":protocol,"forwarderAddresses":["192.0.2.1"],"connectionPool":settings
        }]});
        assert!(ForwardingConfig::read(serde_json::to_vec(&input).unwrap().as_slice()).is_err());
    }
}
