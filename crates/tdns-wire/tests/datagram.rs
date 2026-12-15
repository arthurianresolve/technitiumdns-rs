use std::net::Ipv4Addr;

use hickory_proto::op::Message;
use hickory_proto::rr::RData;
use tdns_wire::datagram::{Datagram, PrivateType, WireError};

fn put_name(p: &mut Vec<u8>, name: &str) {
    for label in name.split('.') {
        p.push(u8::try_from(label.len()).unwrap());
        p.extend_from_slice(label.as_bytes());
    }
    p.push(0);
}

fn put_u16(p: &mut Vec<u8>, value: u16) {
    p.extend_from_slice(&value.to_be_bytes());
}

fn put_rr(p: &mut Vec<u8>, owner: &str, code: u16, data: &[u8]) -> usize {
    put_name(p, owner);
    put_u16(p, code);
    put_u16(p, 1);
    p.extend_from_slice(&300u32.to_be_bytes());
    let length_offset = p.len();
    put_u16(p, u16::try_from(data.len()).unwrap());
    p.extend_from_slice(data);
    length_offset
}

fn fixture_soa(leading_label: &str, compressed: bool) -> (Vec<u8>, usize) {
    let mut packet = vec![0x21, 0x09, 0x84, 0, 0, 1, 0, 2, 0, 0, 0, 0];
    let example_offset = packet.len() + 1 + leading_label.len();
    put_name(&mut packet, &format!("{leading_label}.example"));
    put_u16(&mut packet, 6);
    put_u16(&mut packet, 1);
    let mut soa = Vec::new();
    if compressed {
        for label in ["ns", "hostmaster"] {
            soa.push(u8::try_from(label.len()).unwrap());
            soa.extend_from_slice(label.as_bytes());
            put_u16(&mut soa, 0xc000 | u16::try_from(example_offset).unwrap());
        }
    } else {
        put_name(&mut soa, "ns.example");
        put_name(&mut soa, "hostmaster.example");
    }
    for value in [127u32, 3600, 600, 86_400, 900] {
        soa.extend_from_slice(&value.to_be_bytes());
    }
    let rdlength = put_rr(&mut packet, "example", 6, &soa);
    put_rr(&mut packet, "marker.example", 1, &[192, 0, 2, 19]);
    (packet, rdlength)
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
        let (packet, offset) = fixture_soa(leading_label, compressed);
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
    let (packet, _) = fixture_soa("probe", true);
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
        fixture_soa("probe", true).0,
        fixture_soa("probe", false).0,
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
