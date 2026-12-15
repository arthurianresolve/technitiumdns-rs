use tdns_wire::datagram::{Datagram, PrivateType, WireError};
use tdns_wire::private_rdata::{ForwardProxy, ForwardTransport, PrivateRdata, PrivateRdataError};

const HEADER: [u8; 12] = [0, 7, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];

#[test]
fn replays_reference_private_and_opaque_record_bytes() {
    let fixtures = include_str!("../../../evidence/s02/private-records/records.tsv");
    let mut cases = 0;
    for line in fixtures.lines() {
        let [id, code, hex]: [&str; 3] = line.split('\t').collect::<Vec<_>>().try_into().unwrap();
        let code = code.parse::<u16>().unwrap();
        let (pairs, remainder) = hex.as_bytes().as_chunks::<2>();
        assert!(remainder.is_empty(), "{id}: partial hex byte");
        let record: Vec<_> = pairs
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        let packet = [HEADER.as_slice(), record.as_slice()].concat();
        let decoded = Datagram::decode(&packet).unwrap();
        let [(actual_code, data)] = decoded
            .opaque_records()
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        assert_eq!(actual_code, code, "{id}");
        assert_eq!(decoded.encode_internal().unwrap(), packet, "{id}");

        let Some(kind) = PrivateType::from_code(code) else {
            assert_eq!(id, "S02-RR-OPAQUE-001");
            assert_eq!(data, [0xc0, 0x0c, 0, 0xff]);
            assert_eq!(decoded.encode_public().unwrap(), packet, "{id}");
            assert_eq!(decoded.private_records().count(), 0, "{id}");
            cases += 1;
            continue;
        };
        assert_eq!(
            decoded.encode_public().unwrap_err(),
            WireError::PrivateRecord(kind)
        );
        let [(observed_kind, typed)] = decoded
            .private_records()
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        assert_eq!(observed_kind, kind, "{id}");
        let typed = typed.unwrap();
        assert_eq!(typed.encode().unwrap(), data, "{id}");
        match (id, typed) {
            ("S02-RR-ANAME-001", PrivateRdata::Aname(name)) => {
                assert_eq!(name.to_ascii(), "Target.Example.")
            }
            ("S02-RR-FWD-001", PrivateRdata::Forwarder(fwd)) => {
                let settings = fwd.settings.unwrap();
                assert_eq!(fwd.target, "192.0.2.3");
                assert_eq!(fwd.transport, ForwardTransport::Tcp);
                assert_eq!(settings.validation_flag, 1);
                assert_eq!(settings.priority, Some(17));
                assert!(matches!(settings.proxy, ForwardProxy::Direct));
            }
            ("S02-RR-FWD-002", PrivateRdata::Forwarder(fwd)) => {
                let settings = fwd.settings.unwrap();
                assert_eq!(fwd.transport, ForwardTransport::Udp);
                assert_eq!(fwd.target, "192.0.2.4");
                assert_eq!(settings.validation_flag, 0);
                assert_eq!(settings.priority, Some(0));
                let ForwardProxy::Socks5(proxy) = settings.proxy else {
                    panic!("{id}: wrong proxy type")
                };
                assert_eq!((proxy.host, proxy.port), ("192.0.2.5", 1080));
                assert_eq!((proxy.username, proxy.password), ("", ""));
            }
            ("S02-RR-APP-001" | "S02-RR-APP-002", PrivateRdata::Application(app)) => {
                assert_eq!((app.name, app.class_path), ("fixture", "Example.Plugin"));
                if id.ends_with("001") {
                    assert_eq!(app.data, r#"{"x":"é"}"#);
                } else {
                    assert_eq!(app.data, "é".repeat(70));
                }
            }
            _ => panic!("{id}: wrong typed result"),
        }
        cases += 1;
    }
    assert_eq!(cases, 6);
}

#[test]
fn preserves_legacy_forwarder_layout_and_extension() {
    for (bytes, validation, proxy, priority, extension) in [
        (b"\x04\x01x".as_slice(), None, None, None, b"".as_slice()),
        (b"\x04\x01x\x01\xfe", Some(1), Some(254), None, b""),
        (
            b"\x04\x01x\x02\xe7\x09\xaa\xbb",
            Some(2),
            Some(231),
            Some(9),
            b"\xaa\xbb",
        ),
    ] {
        let typed = PrivateRdata::decode(PrivateType::Forwarder, bytes).unwrap();
        assert_eq!(typed.encode().unwrap(), bytes);
        let PrivateRdata::Forwarder(fwd) = typed else {
            unreachable!()
        };
        assert_eq!(fwd.transport, ForwardTransport::HttpsJson);
        assert_eq!(fwd.transport.effective(), ForwardTransport::Https);
        assert_eq!(
            fwd.settings.map(|settings| settings.validation_flag),
            validation
        );
        if let Some(settings) = fwd.settings {
            assert_eq!(settings.priority, priority);
            assert_eq!(settings.extension, extension);
            assert_eq!(
                match settings.proxy {
                    ForwardProxy::Direct => Some(254),
                    ForwardProxy::Other(value) => Some(value),
                    _ => None,
                },
                proxy
            );
        }
    }
}

#[test]
fn rejects_malformed_typed_payloads_without_exposing_record_content() {
    use PrivateRdataError as Error;
    use PrivateType::{Aname, Application, Forwarder};
    for (kind, bytes, error) in [
        (Aname, b"\xc0\0".as_slice(), Error::InvalidName),
        (Aname, b"\0\0", Error::TrailingBytes),
        (Application, b"\x02", Error::UnsupportedApplication(2)),
        (Application, b"\x01\0\0\x80\0", Error::InvalidEncoding),
        (Application, b"\x01\0\0\xff\xff\x07", Error::TooLong),
        (Application, b"\x01\0\0\x01\xff", Error::InvalidText),
        (Application, b"\x01\0\0\0\x07", Error::TrailingBytes),
        (Forwarder, b"\0\x01\xff", Error::InvalidText),
        (Forwarder, b"\x01\x01x\x01", Error::Truncated),
        (Forwarder, b"\x01\x01x\x01\x01\x01x\x30", Error::Truncated),
    ] {
        assert_eq!(PrivateRdata::decode(kind, bytes).unwrap_err(), error);
    }

    let typed = PrivateRdata::decode(Application, b"\x01\0\0\x0efixture-secret").unwrap();
    let mut packet = HEADER.to_vec();
    packet.extend_from_slice(b"\x00\xff\x02\0\x01\0\0\0\0\0\x12\x01\0\0\x0efixture-secret");
    let datagram = Datagram::decode(&packet).unwrap();
    assert!(!format!("{typed:?} {datagram:?}").contains("fixture-secret"));
}

#[test]
fn zero_length_opaque_and_private_records_are_visible() {
    for code in [65_003_u16, PrivateType::Forwarder.code()] {
        let mut packet = HEADER.to_vec();
        packet.push(0);
        packet.extend_from_slice(&code.to_be_bytes());
        packet.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
        let datagram = Datagram::decode(&packet).unwrap();
        assert_eq!(
            datagram.opaque_records().collect::<Vec<_>>(),
            [(code, b"".as_slice())]
        );
        assert_eq!(datagram.encode_internal().unwrap(), packet);
        if code == PrivateType::Forwarder.code() {
            let (_, result) = datagram.private_records().next().unwrap();
            assert_eq!(result.unwrap_err(), PrivateRdataError::Truncated);
            assert_eq!(
                datagram.encode_public().unwrap_err(),
                WireError::PrivateRecord(PrivateType::Forwarder)
            );
        } else {
            assert_eq!(datagram.encode_public().unwrap(), packet);
        }
    }
    let mut invalid = HEADER.to_vec();
    invalid.extend_from_slice(b"\0\0\x01\0\x01\0\0\0\0\0\0");
    assert_eq!(
        Datagram::decode(&invalid).unwrap_err(),
        WireError::InvalidMessage
    );
}
