use hickory_proto::op::Message;
use tdns_testkit::dns_fixtures::{fixture_soa, put_rr};
use tdns_wire::datagram::{Datagram, ResponseCode, WireError};

const HEADER: [u8; 12] = [0, 7, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];

#[test]
fn q035_delegation_types_remain_opaque_on_the_wire() {
    // S06-DELEG-001. IANA temporary assignments expiring 2027-10-16,
    // draft-ietf-deleg-13 and Knot DNS 3.6.3. No signalling or routing.
    for code in [61_440, 54, 65_003] {
        let data = [0xff, 0x78, 0, 3, 0xc0, 0x0c, 0];
        let mut packet = HEADER.to_vec();
        put_rr(&mut packet, "child.example", code, &data);
        let decoded = Datagram::decode(&packet).unwrap();
        assert_eq!(decoded.private_records().count(), 0);
        assert_eq!(
            decoded.opaque_records().collect::<Vec<_>>(),
            [(code, data.as_slice())]
        );
        // Includes owner, type, class, TTL, length and unknown parameters.
        assert_eq!(decoded.encode_internal().unwrap(), packet);
        assert_eq!(decoded.encode_public().unwrap(), packet);
        *packet.last_mut().unwrap() ^= 1;
        assert_ne!(decoded.encode_public().unwrap(), packet);
    }
}

#[test]
fn q036_decode_consumes_exactly_one_message_at_name_boundaries() {
    // S02-DECODE-001 and S02-DECODE-002. The first owner is 255 wire
    // octets including the root. The following record has a distinct owner.
    for data in [b"".as_slice(), b"x"] {
        let mut packet = HEADER.to_vec();
        packet[7] = 2;
        let name = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61),
        ]
        .join(".");
        put_rr(&mut packet, &name, 65_003, data);
        let next = packet.len();
        put_rr(&mut packet, "other.example", 1, &[192, 0, 2, 17]);
        let mut too_long = HEADER.to_vec();
        put_rr(&mut too_long, &(name + "d"), 65_003, data);
        let mut impossible_count = packet.clone();
        impossible_count[6] = 1;
        for invalid in [too_long.as_slice(), &packet[..next + 2], &impossible_count] {
            assert_eq!(
                Datagram::decode(invalid).unwrap_err(),
                WireError::InvalidMessage
            );
        }
        let decoded = Datagram::decode(&packet).unwrap();
        assert_eq!(decoded.encode_public().unwrap(), packet);
        assert_eq!(
            decoded.opaque_records().collect::<Vec<_>>(),
            [(65_003, data)]
        );
    }
}

#[test]
fn q036_empty_known_record_still_requires_update_opcode() {
    let mut packet = HEADER.to_vec();
    put_rr(&mut packet, "record.example", 1, &[]);
    assert_eq!(
        Datagram::decode(&packet).unwrap_err(),
        WireError::InvalidMessage
    );
    packet[2] = 0x28;
    let update = Datagram::decode(&packet).unwrap();
    assert!(!update.is_standard_query());
    assert_eq!(update.encode_internal().unwrap(), packet);
}

#[test]
fn zone_reply_replaces_sections_and_retains_question_and_edns() {
    let mut fixture = fixture_soa("zone", false);
    fixture.query[11] = 1;
    fixture
        .query
        .extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
    let query = Datagram::decode(&fixture.query).unwrap();
    let mut expected = Message::from_vec(&fixture.response).unwrap().answers;
    let glue = expected.split_off(1);
    let mut reply = query
        .reply(ResponseCode::NoError, true, 1232)
        .with_zone_records(true, expected.clone(), vec![], vec![])
        .with_zone_records(false, vec![], expected.clone(), glue.clone());
    reply.set_recursion_available(false);
    assert!(reply.is_answer_to(&query));
    let message = Message::from_vec(&reply.encode_public().unwrap()).unwrap();
    assert_eq!(message.edns.unwrap().max_payload(), 1232);
    assert!(!message.metadata.authoritative);
    assert!(!message.metadata.recursion_available);
    assert!(message.answers.is_empty());
    assert_eq!(message.authorities, expected);
    assert_eq!(message.additionals, glue);
}
