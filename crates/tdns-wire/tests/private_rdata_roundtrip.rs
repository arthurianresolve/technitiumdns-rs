//! Encoder/decoder agreement for Technitium's private ANAME, FWD and APP RDATA.

use hickory_proto::rr::Name;
use tdns_wire::datagram::PrivateType::{self, Aname, Application, Forwarder as Fwd};
use tdns_wire::private_rdata::{
    Application as App, ForwardProxy, ForwardSettings, ForwardTransport, Forwarder, PrivateRdata,
    PrivateRdataError as E, ProxyEndpoint,
};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// encode -> decode -> compare -> re-encode, with hex in every failure message.
fn assert_round_trip(value: &PrivateRdata<'_>) {
    let kind = value.kind();
    let bytes = value
        .encode()
        .unwrap_or_else(|e| panic!("{kind:?} encode: {e}"));
    let decoded = PrivateRdata::decode(kind, &bytes)
        .unwrap_or_else(|e| panic!("{kind:?} decode ({e}) of {}", hex(&bytes)));
    assert!(&decoded == value, "{kind:?} mismatch for {}", hex(&bytes));
    let again = decoded.encode().unwrap();
    assert_eq!(again, bytes, "{kind:?} re-encode drift for {}", hex(&bytes));
}

fn fwd<'a>(
    transport: ForwardTransport,
    target: &'a str,
    settings: Option<ForwardSettings<'a>>,
) -> PrivateRdata<'a> {
    PrivateRdata::Forwarder(Forwarder {
        transport,
        target,
        settings,
    })
}

fn settings<'a>(
    proxy: ForwardProxy<'a>,
    priority: Option<u8>,
    extension: &'a [u8],
) -> ForwardSettings<'a> {
    ForwardSettings {
        validation_flag: 1,
        proxy,
        priority,
        extension,
    }
}

fn endpoint<'a>(host: &'a str, user: &'a str, pass: &'a str) -> ProxyEndpoint<'a> {
    ProxyEndpoint {
        host,
        port: 3128,
        username: user,
        password: pass,
    }
}

/// Uncompressed wire name made of `a`-labels with the given lengths.
fn raw_name(labels: &[usize]) -> Vec<u8> {
    let mut out = Vec::new();
    for &len in labels {
        out.push(u8::try_from(len).unwrap());
        out.extend(std::iter::repeat_n(b'a', len));
    }
    out.push(0);
    out
}

// ---------------------------------------------------------------------------
// FWD
// ---------------------------------------------------------------------------

#[test]
fn constructed_values_survive_encode_then_decode() {
    let ep = endpoint("p.example", "u", "p");
    let values = [
        fwd(ForwardTransport::Udp, "192.0.2.1", None),
        fwd(
            ForwardTransport::Tls,
            "dns.example",
            Some(settings(ForwardProxy::Default, None, b"")),
        ),
        fwd(
            ForwardTransport::Https,
            "h.example",
            Some(settings(ForwardProxy::Http(ep), Some(3), b"\x01\x02")),
        ),
        fwd(
            ForwardTransport::HttpsJson,
            "j.example",
            Some(settings(ForwardProxy::Default, Some(1), b"")),
        ),
        fwd(
            ForwardTransport::Quic,
            "q.example",
            Some(settings(ForwardProxy::Socks5(ep), Some(0), b"")),
        ),
        fwd(ForwardTransport::UdpProxy, "u.example", None),
        fwd(
            ForwardTransport::TcpProxy,
            "t.example",
            Some(settings(ForwardProxy::Direct, Some(9), b"")),
        ),
        fwd(
            ForwardTransport::Other(77),
            "o.example",
            Some(settings(ForwardProxy::Other(7), None, b"")),
        ),
    ];
    for value in &values {
        assert_round_trip(value);
    }
}

#[test]
fn every_transport_byte_round_trips() {
    for code in 0..=255u8 {
        let bytes = [code, 1, b'x'];
        let value = PrivateRdata::decode(Fwd, &bytes).unwrap();
        assert_eq!(value.encode().unwrap(), bytes, "transport {code}");
    }
}

#[test]
fn every_proxy_byte_either_fails_or_round_trips() {
    // Codes 1 and 2 need endpoint bytes and fail with Truncated here.
    for code in 0..=255u8 {
        let bytes = [0u8, 1, b'x', 1, code];
        if let Ok(value) = PrivateRdata::decode(Fwd, &bytes) {
            assert_eq!(value.encode().unwrap(), bytes, "proxy {code}");
        }
    }
}

#[test]
fn legacy_https_json_selector_is_preserved_on_the_wire() {
    let bytes = fwd(ForwardTransport::HttpsJson, "h", None)
        .encode()
        .unwrap();
    assert_eq!(bytes[0], 4);
    let PrivateRdata::Forwarder(decoded) = PrivateRdata::decode(Fwd, &bytes).unwrap() else {
        unreachable!()
    };
    assert_eq!(decoded.transport, ForwardTransport::HttpsJson);
    assert_eq!(decoded.transport.effective(), ForwardTransport::Https);
}

#[test]
fn encoder_rejects_unrepresentable_or_ambiguous_values() {
    let long = "a".repeat(256);
    let ext = [1u8];
    let socks = |ep| Some(settings(ForwardProxy::Socks5(ep), None, b""));
    for (value, error) in [
        // target
        (fwd(ForwardTransport::Udp, &long, None), E::TooLong),
        (fwd(ForwardTransport::Udp, "dns.é", None), E::InvalidText),
        // transport codes that the decoder maps to a named variant
        (
            fwd(ForwardTransport::Other(0), "x", None),
            E::InvalidEncoding,
        ),
        (
            fwd(ForwardTransport::Other(253), "x", None),
            E::InvalidEncoding,
        ),
        // proxy codes that the decoder maps to a named variant
        (
            fwd(
                ForwardTransport::Udp,
                "x",
                Some(settings(ForwardProxy::Other(2), None, b"")),
            ),
            E::InvalidEncoding,
        ),
        (
            fwd(
                ForwardTransport::Udp,
                "x",
                Some(settings(ForwardProxy::Other(254), None, b"")),
            ),
            E::InvalidEncoding,
        ),
        // extension without a priority byte
        (
            fwd(
                ForwardTransport::Udp,
                "x",
                Some(settings(ForwardProxy::Default, None, &ext)),
            ),
            E::InvalidEncoding,
        ),
        // proxy endpoint fields
        (
            fwd(ForwardTransport::Udp, "x", socks(endpoint("é", "", ""))),
            E::InvalidText,
        ),
        (
            fwd(ForwardTransport::Udp, "x", socks(endpoint(&long, "", ""))),
            E::TooLong,
        ),
        (
            fwd(ForwardTransport::Udp, "x", socks(endpoint("h", &long, ""))),
            E::TooLong,
        ),
        (
            fwd(ForwardTransport::Udp, "x", socks(endpoint("h", "", &long))),
            E::TooLong,
        ),
    ] {
        assert_eq!(value.encode().unwrap_err(), error);
    }
}

#[test]
fn forwarder_total_size_boundary() {
    // 1 transport + 2 target + 1 flag + 1 proxy + 1 priority = 6 fixed bytes.
    let fits = vec![0xAA; 65_529];
    let value = fwd(
        ForwardTransport::Tcp,
        "x",
        Some(settings(ForwardProxy::Default, Some(1), &fits)),
    );
    assert_eq!(value.encode().unwrap().len(), 65_535);
    assert_round_trip(&value);

    for extra in [65_530usize, 65_536] {
        let over = vec![0xAA; extra];
        let value = fwd(
            ForwardTransport::Tcp,
            "x",
            Some(settings(ForwardProxy::Default, Some(1), &over)),
        );
        assert_eq!(value.encode().unwrap_err(), E::TooLong, "{extra}");
    }
}

#[test]
fn s02_decode_001_seeded_private_record_properties_preserve_fields_and_opaque_extensions() {
    // Fixed seed and count make a failing generated example reproducible.
    let mut state = 0x4d59_5df4_d0f3_3173u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for iteration in 0..10_000 {
        let length = (next() % 63 + 1) as usize;
        let label: String = (0..length)
            .map(|_| (b'a' + (next() % 26) as u8) as char)
            .collect();
        let name = Name::from_ascii(format!("{label}.example.org.")).unwrap();
        assert_round_trip(&PrivateRdata::Aname(name));
        let extension: Vec<_> = (0..next() % 512).map(|_| next() as u8).collect();
        let transport = match next() % 6 {
            0 => ForwardTransport::Udp,
            1 => ForwardTransport::Tcp,
            2 => ForwardTransport::Tls,
            3 => ForwardTransport::Https,
            4 => ForwardTransport::Quic,
            _ => ForwardTransport::Other(200),
        };
        let target = format!("{label}.example.org");
        assert_round_trip(&fwd(
            transport,
            &target,
            Some(settings(
                ForwardProxy::Default,
                Some(next() as u8),
                &extension,
            )),
        ));
        let data = format!("synthetic-{iteration}-{}-λ", next());
        assert_round_trip(&PrivateRdata::Application(App {
            name: &label,
            class_path: "Fixture.Handler",
            data: &data,
        }));
    }
}

#[test]
fn debug_output_never_contains_proxy_credentials() {
    let ep = endpoint("h", "alice", "hunter2");
    let value = fwd(
        ForwardTransport::Udp,
        "x",
        Some(settings(ForwardProxy::Http(ep), None, b"")),
    );
    let text = format!("{value:?}");
    assert!(!text.contains("hunter2") && !text.contains("alice"));
}

// ---------------------------------------------------------------------------
// APP
// ---------------------------------------------------------------------------

#[test]
fn application_length_uses_the_canonical_minimal_varint() {
    let cases: [(usize, &[u8]); 5] = [
        (0, &[0x00]),
        (127, &[0x7f]),
        (128, &[0x80, 0x01]),
        (16_383, &[0xff, 0x7f]),
        (16_384, &[0x80, 0x80, 0x01]),
    ];
    for (len, expected) in cases {
        let data = "a".repeat(len);
        let value = PrivateRdata::Application(App {
            name: "",
            class_path: "",
            data: &data,
        });
        let bytes = value.encode().unwrap();
        assert_eq!(&bytes[..3], &[1, 0, 0], "{len}");
        assert_eq!(&bytes[3..3 + expected.len()], expected, "{len}");
        assert_eq!(bytes.len(), 3 + expected.len() + len, "{len}");
        assert_round_trip(&value);
    }
}

#[test]
fn application_large_payloads() {
    let data = "a".repeat(60_000);
    assert_round_trip(&PrivateRdata::Application(App {
        name: "n",
        class_path: "c",
        data: &data,
    }));

    // 65_535 data bytes push the whole RDATA past the limit; 65_536 trips the first check.
    for len in [65_535usize, 65_536] {
        let data = "a".repeat(len);
        let value = PrivateRdata::Application(App {
            name: "n",
            class_path: "c",
            data: &data,
        });
        assert_eq!(value.encode().unwrap_err(), E::TooLong, "{len}");
    }
}

// ---------------------------------------------------------------------------
// ANAME
// ---------------------------------------------------------------------------

#[test]
fn aname_wire_length_boundary() {
    // Wire length = sum(label + 1) + 1 for the root.
    let at_limit = raw_name(&[63, 63, 63, 61]); // 255
    assert_eq!(at_limit.len(), 255);
    let value = PrivateRdata::decode(Aname, &at_limit).unwrap();
    assert_round_trip(&value);
    assert_eq!(value.encode().unwrap(), at_limit);

    for labels in [[63, 63, 63, 62], [63, 63, 63, 63]] {
        let raw = raw_name(&labels); // 256 and 257
        assert_eq!(
            PrivateRdata::decode(Aname, &raw).unwrap_err(),
            E::InvalidName,
            "{} bytes",
            raw.len()
        );
    }
}

#[test]
fn aname_case_is_preserved() {
    assert_round_trip(&PrivateRdata::Aname(
        Name::from_ascii("Target.Example.").unwrap(),
    ));
}

#[test]
fn aname_pointer_shapes_are_all_rejected_as_invalid_names() {
    // A single name can only contain self-referencing or forward pointers.
    // Either hickory or the crate's index check rejects them; the outcome is the contract.
    let cases: [(&str, &[u8]); 5] = [
        ("pointer only", b"\xc0\x00"),
        ("label then self-pointer", b"\x01a\xc0\x00"),
        ("forward pointer", b"\xc0\x02\x01a\x00"),
        ("pointer past end", b"\xc0\x7f"),
        ("truncated pointer", b"\xc0"),
    ];
    for (name, bytes) in cases {
        assert_eq!(
            PrivateRdata::decode(Aname, bytes).unwrap_err(),
            E::InvalidName,
            "{name}"
        );
    }
}

#[test]
fn oversized_input_is_rejected_before_parsing() {
    let big = vec![0u8; 65_536];
    assert_eq!(PrivateRdata::decode(Aname, &big).unwrap_err(), E::TooLong);
    assert_eq!(PrivateRdata::decode(Fwd, &big).unwrap_err(), E::TooLong);
    assert_eq!(
        PrivateRdata::decode(Application, &big).unwrap_err(),
        E::TooLong
    );
}

// ---------------------------------------------------------------------------
// Lossless migration: anything the decoder accepts re-encodes to itself
// ---------------------------------------------------------------------------

fn seeds() -> Vec<(PrivateType, Vec<u8>)> {
    let ep = endpoint("p.example", "u", "p");
    [
        PrivateRdata::Aname(Name::from_ascii("Target.Example.").unwrap()),
        fwd(ForwardTransport::Udp, "192.0.2.1", None),
        fwd(
            ForwardTransport::Https,
            "h.example",
            Some(settings(ForwardProxy::Http(ep), Some(3), b"\x01\x02")),
        ),
        fwd(
            ForwardTransport::Tls,
            "t.example",
            Some(settings(ForwardProxy::Direct, Some(9), b"")),
        ),
        PrivateRdata::Application(App {
            name: "n",
            class_path: "c",
            data: "{\"x\":1}",
        }),
    ]
    .iter()
    .map(|value| (value.kind(), value.encode().unwrap()))
    .collect()
}

#[test]
fn every_accepted_single_byte_mutation_re_encodes_to_itself() {
    for (kind, seed) in seeds() {
        for index in 0..seed.len() {
            for byte in 0..=255u8 {
                let mut mutated = seed.clone();
                mutated[index] = byte;
                if let Ok(value) = PrivateRdata::decode(kind, &mutated) {
                    let again = value
                        .encode()
                        .unwrap_or_else(|e| panic!("{kind:?} @{index}={byte:#04x}: {e}"));
                    assert_eq!(again, mutated, "{kind:?} @{index}={byte:#04x}");
                }
            }
        }
    }
}
