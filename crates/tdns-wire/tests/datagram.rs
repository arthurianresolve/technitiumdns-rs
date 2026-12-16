use std::net::Ipv4Addr;

use hickory_proto::op::Message;
use hickory_proto::rr::RData;
use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use serde_json::{Value, json};
use tdns_wire::datagram::{Datagram, PrivateType, WireError};

use tdns_testkit::dns_fixtures::{SoaFixture, fixture_soa, put_rr, put_u16};

#[test]
fn q033_original_recursive_replies_keep_dnssec_flags_and_diagnostics_on_udp() {
    let reference: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-reply-reference.json"
    ))
    .unwrap();
    let cases = reference["packets"].as_array().unwrap();
    assert_eq!(cases.len(), 54);
    for row in cases {
        let label = format!("{} / {}", row["scenario"], row["query"]);
        let request = Datagram::decode(&decode_hex(row["query_hex"].as_str().unwrap())).unwrap();
        let wire = decode_hex(row["response_hex"].as_str().unwrap());
        let reply = Datagram::decode(&wire).unwrap_or_else(|error| panic!("{label}: {error}"));
        assert!(reply.is_answer_to(&request), "{label}");
        let bytes = reply
            .encode_public_udp(&request, 1232)
            .unwrap_or_else(|error| panic!("{label}: {error}"));
        let original = Message::from_vec(&wire).unwrap();
        let decoded = Message::from_vec(&bytes).unwrap();
        assert_eq!(decoded, original, "re-encoded semantic packet for {label}");
        assert_eq!(
            row["rcode"],
            u16::from(decoded.metadata.response_code),
            "{label}"
        );
        assert_eq!(row["ad"], decoded.metadata.authentic_data, "{label}");
        assert_eq!(row["cd"], decoded.metadata.checking_disabled, "{label}");
        assert_eq!(
            row["udp_payload"],
            json!(decoded.edns.as_ref().map(|edns| edns.max_payload())),
            "{label}"
        );
        assert_eq!(
            row["dnssec_ok"],
            decoded
                .edns
                .as_ref()
                .is_some_and(|edns| edns.flags().dnssec_ok),
            "{label}"
        );
        let extended_errors: Vec<_> = decoded
            .edns
            .as_ref()
            .into_iter()
            .flat_map(|edns| edns.options().get_all(EdnsCode::Unknown(15)))
            .map(|option| match option {
                EdnsOption::Unknown(15, data) if data.len() >= 2 => json!({
                    "code": u16::from_be_bytes([data[0], data[1]]),
                    "text": std::str::from_utf8(&data[2..]).unwrap(),
                }),
                _ => panic!("unexpected EDE encoding for {label}"),
            })
            .collect();
        assert_eq!(row["ede"], json!(extended_errors), "{label}");
    }
}

fn decode_hex(value: &str) -> Vec<u8> {
    assert_eq!(value.len() % 2, 0);
    (0..value.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&value[index..index + 2], 16).unwrap())
        .collect()
}

#[test]
fn q021_compression_layout_and_record_boundaries() {
    // RFC 1035 sections 3.3.13 and 4.1.4. The test packet is built independently
    // of the codec and constrains both the advertised length and the next RR.
    for (leading_label, compressed, length) in [
        ("probe", false, 52),
        ("probe", true, 38),
        ("longer-probe", true, 38),
    ] {
        let SoaFixture {
            response: packet,
            rdlength: offset,
            ..
        } = fixture_soa(leading_label, compressed);
        assert_eq!(
            u16::from_be_bytes(packet[offset..offset + 2].try_into().unwrap()),
            length
        );
        assert_eq!(
            packet[offset + usize::from(length) + 2],
            6,
            "next owner label starts at the claimed boundary"
        );
        let encoded = Datagram::decode(&packet).unwrap().encode_public().unwrap();
        let observed = Message::from_vec(&encoded).unwrap();
        let RData::SOA(soa) = &observed.answers[0].data else {
            panic!("missing SOA")
        };
        assert_eq!(soa.mname.to_ascii(), "ns.example.");
        assert_eq!(soa.rname.to_ascii(), "hostmaster.example.");
        assert_eq!(
            (soa.serial, soa.refresh, soa.retry, soa.expire, soa.minimum),
            (127, 3600, 600, 86_400, 900)
        );
        assert_eq!(observed.answers[1].name.to_ascii(), "marker.example.");
        assert!(
            matches!(observed.answers[1].data, RData::A(a) if a.0 == Ipv4Addr::new(192, 0, 2, 19))
        );
        assert_eq!(observed.answers.len(), 2);

        let mut shifted = packet.clone();
        shifted[offset + 1] -= 1;
        assert!(matches!(
            Datagram::decode(&shifted),
            Err(WireError::InvalidMessage)
        ));
    }
}

#[test]
fn private_codes_preserve_bytes_but_cannot_leave_as_client_records() {
    // Synthetic names and forwarding metadata contain no real deployment information.
    let payloads: &[(u16, &[u8])] = &[
        (65_280, b"\x06target\x07example\0"),
        (65_281, b"\x01\x09192.0.2.3\x00\x00\x00"),
        (65_282, b"\x01\x03app\x05Class\x02{}"),
        (65_003, b"\xc0\x0c\x00\xff"),
    ];
    for &(code, payload) in payloads {
        let mut packet = vec![0x21, 0x09, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        put_rr(&mut packet, "example", code, payload);
        let decoded = Datagram::decode(&packet).unwrap();
        assert_eq!(
            decoded.opaque_records().collect::<Vec<_>>(),
            [(code, payload)]
        );
        let encoded = decoded.encode_internal().unwrap();
        assert_eq!(encoded, packet);
        match PrivateType::from_code(code) {
            Some(kind) => assert_eq!(decoded.encode_public(), Err(WireError::PrivateRecord(kind))),
            None => assert_eq!(decoded.encode_public(), Ok(packet)),
        }
    }
}

#[test]
fn truncated_and_trailing_octets_are_rejected() {
    let packet = fixture_soa("probe", true).response;
    for end in 0..packet.len() {
        assert!(
            Datagram::decode(&packet[..end]).is_err(),
            "accepted prefix length {end}"
        );
    }
    let mut trailing = packet;
    trailing.push(0);
    assert!(matches!(
        Datagram::decode(&trailing),
        Err(WireError::TrailingBytes)
    ));
    assert!(matches!(
        Datagram::decode(&[0; 65_536]),
        Err(WireError::Oversized)
    ));
}

#[test]
fn q021_empty_opaque_decode_preserves_the_extended_rcode() {
    // RFC 6891 section 6.1.3. The extended RCODE byte is the first octet
    // of the OPT TTL field. A value of 1 with a zero header RCODE encodes 16.
    let opt = [0, 0, 41, 4, 208, 1, 0, 0, 0, 0, 0];
    for data in [&[][..], &[0xff][..]] {
        let mut packet = vec![0x21, 0x09, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 1];
        put_rr(&mut packet, "example", 65_003, data);
        packet.extend_from_slice(&opt);

        assert_eq!(
            u16::from(Datagram::decode(&packet).unwrap().response_code()),
            16
        );
        packet.push(0);
        assert_eq!(
            Datagram::decode(&packet).unwrap_err(),
            WireError::TrailingBytes
        );
    }
}

fn exact_size_txt(size: usize, edns: Option<u16>) -> Vec<u8> {
    let extra_header = u8::from(edns.is_some());
    let mut packet = vec![0x21, 0x09, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, extra_header];
    let reserve_for_opt = if edns.is_some() { 11 } else { 0 };
    // "example" has nine wire bytes and its RR trailer has ten bytes.
    let mut payload_bytes = size - packet.len() - 19 - reserve_for_opt;
    let mut text = Vec::new();
    while payload_bytes > 0 {
        let chunk = (payload_bytes - 1).min(255);
        text.push(u8::try_from(chunk).unwrap());
        text.extend(std::iter::repeat_n(b'x', chunk));
        payload_bytes -= chunk + 1;
    }
    put_rr(&mut packet, "example", 16, &text);
    if let Some(advertised) = edns {
        packet.push(0);
        put_u16(&mut packet, 41);
        put_u16(&mut packet, advertised);
        packet.extend_from_slice(&[0; 6]);
    }
    assert_eq!(packet.len(), size);
    packet
}

#[test]
fn q021_prepares_exact_payload_sizes_and_edns_boundaries() {
    // The prospective S03 cap is 1232, with a 512-byte minimum under RFC 6891.
    // These are serialized inputs for future socket tests, not transport results.
    for (advertised, effective) in [
        (None, 512),
        (Some(400), 512),
        (Some(512), 512),
        (Some(1024), 1024),
        (Some(1232), 1232),
        (Some(4096), 1232),
    ] {
        for size in [effective - 1, effective, effective + 1] {
            let input = exact_size_txt(size, advertised);
            assert!(Datagram::decode(&input).is_ok());
            let observed = Message::from_vec(&input).unwrap();
            assert!(matches!(observed.answers[0].data, RData::TXT(_)));
            if let Some(size) = advertised {
                let class = &input[input.len() - 8..input.len() - 6];
                assert_eq!(u16::from_be_bytes(class.try_into().unwrap()), size);
            }
            assert_eq!(
                observed.edns.as_ref().map(|opt| opt.max_payload()),
                advertised.map(|size| size.max(512)),
            );
            // Positive control and one-byte-over control for the fixture observer.
            assert_eq!(input.len() <= effective, size != effective + 1);
        }
    }
}

#[test]
fn bounded_mutations_do_not_panic_the_decoder() {
    let seeds = [
        fixture_soa("probe", true).response,
        fixture_soa("probe", false).response,
        exact_size_txt(513, Some(400)),
    ];
    for packet in seeds {
        for index in 0..packet.len() {
            for mask in [0x01, 0x80, 0xff] {
                let mut mutated = packet.clone();
                mutated[index] ^= mask;
                let _ = Datagram::decode(&mutated);
            }
        }
    }
}
