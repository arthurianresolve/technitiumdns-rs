use std::net::{IpAddr, Ipv4Addr};

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsCode, EdnsOption};
use hickory_proto::rr::{Name, RecordType};
use hickory_proto::rr::{RData, Record};
use ipnet::IpNet;
use serde_json::{Value, json};
use tdns_wire::datagram::{Datagram, PrivateType, ValidatedDnssecStatus, WireError};

use tdns_testkit::dns_fixtures::{SoaFixture, fixture_soa, put_rr, put_u16};

#[test]
fn s05_forward_004_encrypted_query_padding_preserves_edns_and_respects_the_offer() {
    let mut query = Message::query();
    query.metadata.checking_disabled = true;
    query.add_query(Query::query(
        Name::from_ascii("lab.example.com.").unwrap(),
        RecordType::A,
    ));
    let bare = Datagram::decode(&query.to_vec().unwrap()).unwrap();
    assert!(
        bare.encode_encrypted_query_with_padding()
            .unwrap()
            .is_none()
    );

    let mut edns = Edns::new();
    edns.set_dnssec_ok(true).set_max_payload(512);
    edns.options_mut()
        .insert(EdnsOption::Subnet(ClientSubnet::new(
            "198.51.100.0".parse().unwrap(),
            24,
            0,
        )));
    query.set_edns(edns.clone());
    let expected = query.to_vec().unwrap();
    let mut exact_boundary = query.clone();
    exact_boundary
        .edns
        .as_mut()
        .unwrap()
        .options_mut()
        .insert(EdnsOption::Unknown(
            65_001,
            vec![0; 128 - expected.len() - 4],
        ));
    let exact_boundary = exact_boundary.to_vec().unwrap();
    assert_eq!(exact_boundary.len(), 128);
    let aligned = Datagram::decode(&exact_boundary).unwrap();
    assert_eq!(
        aligned.encode_encrypted_query_with_padding().unwrap(),
        Some(exact_boundary)
    );

    edns.options_mut()
        .insert(EdnsOption::Unknown(12, vec![1; 16]));
    edns.options_mut()
        .insert(EdnsOption::Unknown(12, vec![2; 8]));
    query.set_edns(edns.clone());
    let request = Datagram::decode(&query.to_vec().unwrap()).unwrap();
    let wire = request
        .encode_encrypted_query_with_padding()
        .unwrap()
        .unwrap();
    assert_eq!(wire.len(), 128);
    let padded = Message::from_vec(&wire).unwrap();
    let options = padded.edns.unwrap();
    let pads = options.options().get_all(EdnsCode::Padding);
    assert_eq!(
        pads,
        vec![&EdnsOption::Unknown(12, vec![0; 128 - expected.len() - 4])]
    );
    let mut restored = Datagram::decode(&wire).unwrap();
    assert_eq!(restored.strip_edns_padding(), 128 - expected.len());
    assert_eq!(restored.encode_internal().unwrap(), expected);

    edns.set_max_payload(520);
    edns.options_mut().remove(EdnsCode::Padding);
    edns.options_mut().insert(EdnsOption::Unknown(
        65_001,
        vec![0; 515 - expected.len() - 4],
    ));
    query.set_edns(edns);
    let wire = query.to_vec().unwrap();
    assert_eq!(wire.len(), 515);
    let request = Datagram::decode(&wire).unwrap();
    assert_eq!(
        request.encode_encrypted_query_with_padding().unwrap(),
        Some(wire)
    );
}

#[test]
fn s03_ede_options_compact_valid_keeps_the_wire_order_and_bytes() {
    // Independent wire data for the ordered case. The first EDE occurs before
    // either removal and the second follows a malformed EDE and another option.
    let prefix = [
        0x5e, 1, 0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 1, // response with one OPT
        0, 0, 41, 4, 208, 0, 0, 0, 0,
    ];
    let valid = [0, 15, 0, 2, 0, 15];
    let other = [0, 16, 0, 3, 0, 1, 2];
    let short = [0, 15, 0, 1, 0];
    let neutral = [0, 15, 0, 4, 0, 0, b'o', b'k'];
    let empty = [0, 15, 0, 0];
    let last = [0, 16, 0, 2, 3, 4];
    let packet = |options: &[&[u8]]| {
        let payload = options.concat();
        let length = u16::try_from(payload.len()).unwrap().to_be_bytes();
        [prefix.as_slice(), &length, &payload].concat()
    };
    let wire = packet(&[&valid, &other, &short, &neutral, &empty, &last]);
    let expected = packet(&[&valid, &other, &neutral, &last]);
    let mut reply = Datagram::decode(&wire).unwrap();
    assert_eq!(reply.encode_internal().unwrap(), wire);
    for _ in 0..2 {
        reply.discard_malformed_response_ede();
        assert_eq!(reply.encode_internal().unwrap(), expected);
    }
}

#[test]
fn s05_forward_002_validated_a_reply_uses_local_proof_and_only_peer_ede() {
    let name = Name::from_ascii("lab.example.com.").unwrap();
    let mut client = Message::query();
    client.metadata.id = 7;
    client.metadata.recursion_desired = true;
    client.add_query(Query::query(name.clone(), RecordType::A));
    let mut client_edns = Edns::new();
    client_edns.set_dnssec_ok(true);
    client_edns
        .options_mut()
        .insert(EdnsOption::Unknown(65_001, vec![1, 2, 3]));
    client.set_edns(client_edns);
    let request = Datagram::decode(&client.to_vec().unwrap()).unwrap();

    let mut upstream = Message::response(99, OpCode::Query);
    upstream.queries.clone_from(&client.queries);
    upstream.metadata.authentic_data = true;
    upstream.add_answer(Record::from_rdata(
        name,
        60,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 42))),
    ));
    let mut peer_edns = Edns::new();
    peer_edns.set_dnssec_ok(true);
    peer_edns
        .options_mut()
        .insert(EdnsOption::Unknown(15, vec![0, 0]));
    peer_edns
        .options_mut()
        .insert(EdnsOption::Unknown(65_002, vec![9]));
    upstream.set_edns(peer_edns);
    let wire = upstream.to_vec().unwrap();

    let mut insecure = Datagram::decode(&wire).unwrap();
    insecure
        .shape_validated_a_response(&request, 1232, ValidatedDnssecStatus::Insecure)
        .unwrap();
    let insecure = Message::from_vec(&insecure.encode_public().unwrap()).unwrap();
    assert_eq!(insecure.metadata.id, 7);
    assert!(!insecure.metadata.authentic_data);
    assert!(insecure.metadata.recursion_available);
    assert!(insecure.edns.as_ref().unwrap().flags().dnssec_ok);
    assert!(
        insecure
            .edns
            .as_ref()
            .unwrap()
            .options()
            .get(EdnsCode::Unknown(15))
            .is_some()
    );
    assert!(
        insecure
            .edns
            .as_ref()
            .unwrap()
            .options()
            .get(EdnsCode::Unknown(65_001))
            .is_none()
    );
    assert!(
        insecure
            .edns
            .as_ref()
            .unwrap()
            .options()
            .get(EdnsCode::Unknown(65_002))
            .is_none()
    );

    let mut secure = Datagram::decode(&wire).unwrap();
    secure
        .shape_validated_a_response(&request, 1232, ValidatedDnssecStatus::Secure)
        .unwrap();
    let secure = Message::from_vec(&secure.encode_public().unwrap()).unwrap();
    assert!(secure.metadata.authentic_data);
    assert_eq!(secure.metadata.id, 7);

    let mut no_do = client.clone();
    no_do.edns.as_mut().unwrap().set_dnssec_ok(false);
    let no_do = Datagram::decode(&no_do.to_vec().unwrap()).unwrap();
    let mut no_do_reply = Datagram::decode(&wire).unwrap();
    no_do_reply
        .shape_validated_a_response(&no_do, 1232, ValidatedDnssecStatus::Secure)
        .unwrap();
    let no_do_reply = Message::from_vec(&no_do_reply.encode_public().unwrap()).unwrap();
    assert!(no_do_reply.metadata.authentic_data);
    assert!(!no_do_reply.edns.as_ref().unwrap().flags().dnssec_ok);
    assert_eq!(no_do_reply.answers.len(), 1);

    client.edns = None;
    let no_edns = Datagram::decode(&client.to_vec().unwrap()).unwrap();
    let mut no_edns_reply = Datagram::decode(&wire).unwrap();
    no_edns_reply
        .shape_validated_a_response(&no_edns, 1232, ValidatedDnssecStatus::Secure)
        .unwrap();
    let no_edns_reply = Message::from_vec(&no_edns_reply.encode_public().unwrap()).unwrap();
    assert!(no_edns_reply.metadata.authentic_data);
    assert!(no_edns_reply.edns.is_none());
    assert_eq!(no_edns_reply.answers.len(), 1);

    let mut empty = Message::response(99, OpCode::Query);
    empty.queries.clone_from(&client.queries);
    let mut empty = Datagram::decode(&empty.to_vec().unwrap()).unwrap();
    assert!(matches!(
        empty.shape_validated_a_response(&no_edns, 1232, ValidatedDnssecStatus::Secure),
        Err(WireError::InvalidMessage)
    ));
    client.metadata.checking_disabled = true;
    let no_edns_cd = Datagram::decode(&client.to_vec().unwrap()).unwrap();
    assert!(matches!(
        empty.shape_checking_disabled_bogus_a_response(&no_edns_cd, 1232),
        Err(WireError::InvalidMessage)
    ));
}

#[test]
fn doh_age_saturates_ttls_in_each_dns_record_section() {
    let name = Name::from_ascii("age.example.").unwrap();
    let record = |ttl| {
        Record::from_rdata(
            name.clone(),
            ttl,
            RData::A(A("192.0.2.45".parse().unwrap())),
        )
    };
    let mut message = Message::new(1, MessageType::Response, OpCode::Query);
    message.add_answer(record(60));
    message.add_authority(record(20));
    message.add_additional(record(10));
    let mut datagram = Datagram::decode(&message.to_vec().unwrap()).unwrap();
    datagram.age_resource_records(30);
    let aged = Message::from_vec(&datagram.encode_public().unwrap()).unwrap();
    assert_eq!(aged.answers[0].ttl, 30);
    assert_eq!(aged.authorities[0].ttl, 0);
    assert_eq!(aged.additionals[0].ttl, 0);
    datagram.age_resource_records(u64::MAX);
    let expired = Message::from_vec(&datagram.encode_public().unwrap()).unwrap();
    assert_eq!(expired.answers[0].ttl, 0);
}

#[test]
fn s03_udp_002_keeps_complete_packet_when_capped_recompression_would_grow() {
    let name = Name::from_ascii("example.com.").unwrap();
    let glue = Name::from_ascii("host.fixture.example.").unwrap();
    let mut query = Message::query();
    query.metadata.id = 0x1234;
    query.add_query(Query::query(name.clone(), RecordType::A));
    let mut client_edns = Edns::new();
    client_edns.set_max_payload(512);
    query.set_edns(client_edns);
    let request = Datagram::decode(&query.to_vec().unwrap()).unwrap();

    let mut response = Message::new(0x1234, MessageType::Response, OpCode::Query);
    response.queries.clone_from(&query.queries);
    response.add_answer(Record::from_rdata(
        name,
        60,
        RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
    ));
    for last_octet in 0..27 {
        response.add_additional(Record::from_rdata(
            glue.clone(),
            60,
            RData::A(A(Ipv4Addr::new(192, 0, 2, last_octet))),
        ));
    }
    let mut server_edns = Edns::new();
    server_edns.set_max_payload(1232);
    response.set_edns(server_edns);
    let answer = Datagram::decode(&response.to_vec().unwrap()).unwrap();
    let complete = answer.encode_public().unwrap();
    assert!(complete.len() <= 512);

    assert_eq!(answer.encode_public_udp(&request, 1232).unwrap(), complete);
}

#[test]
fn many_failure_diagnostics_keep_the_newest_reply_encodable() {
    let mut query = Message::new(47000, MessageType::Query, OpCode::Query);
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(
        Name::from_ascii("failures.example.").unwrap(),
        RecordType::A,
    ));
    query.set_edns(Edns::new());
    let request = Datagram::decode(&query.to_vec().unwrap()).unwrap();
    let mut reply = request.reply(ResponseCode::ServFail, true, 1232);
    let newest = [22u16.to_be_bytes().as_slice(), &vec![b'n'; 40000]].concat();
    let oldest = [22u16.to_be_bytes().as_slice(), &vec![b'o'; 40000]].concat();
    reply.append_response_ede(&newest).unwrap();
    reply.append_response_ede(&oldest).unwrap();
    assert!(matches!(
        reply.encode_internal(),
        Err(WireError::Oversized | WireError::CannotEncode)
    ));
    let omitted = reply.fit_response_ede_count().unwrap();
    assert_eq!(omitted, 1);
    assert_eq!(
        reply.response_ede().collect::<Vec<_>>(),
        vec![newest.as_slice()]
    );
    assert!(reply.encode_internal().is_ok());
}

#[test]
fn failure_diagnostic_fitting_preserves_just_below_and_at_message_limit() {
    let mut query = Message::new(47002, MessageType::Query, OpCode::Query);
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(
        Name::from_ascii("boundary.example.").unwrap(),
        RecordType::A,
    ));
    query.set_edns(Edns::new());
    let request = Datagram::decode(&query.to_vec().unwrap()).unwrap();
    let reply_with_ede_len = |length: usize| {
        let mut reply = request.reply(ResponseCode::ServFail, true, 1232);
        let mut diagnostic = vec![b'x'; length];
        diagnostic[..2].copy_from_slice(&22u16.to_be_bytes());
        reply.append_response_ede(&diagnostic).unwrap();
        reply
    };

    let mut low = 2;
    let mut high = u16::MAX as usize;
    while low < high {
        let length = low + (high - low).div_ceil(2);
        if reply_with_ede_len(length).encode_internal().is_ok() {
            low = length;
        } else {
            high = length - 1;
        }
    }

    let mut at_limit = reply_with_ede_len(low);
    let at_wire = at_limit.encode_internal().unwrap();
    assert_eq!(at_wire.len(), u16::MAX as usize);
    assert_eq!(at_limit.fit_response_ede_count().unwrap(), 0);

    let mut below_limit = reply_with_ede_len(low - 1);
    let below_wire = below_limit.encode_internal().unwrap();
    assert_eq!(below_wire.len() + 1, at_wire.len());
    assert_eq!(below_limit.fit_response_ede_count().unwrap(), 0);

    let mut above_limit = reply_with_ede_len(low);
    above_limit
        .append_response_ede(&22u16.to_be_bytes())
        .unwrap();
    assert!(matches!(
        above_limit.encode_internal(),
        Err(WireError::Oversized | WireError::CannotEncode)
    ));
    assert_eq!(above_limit.fit_response_ede_count().unwrap(), 1);
    assert_eq!(above_limit.encode_internal().unwrap().len(), at_wire.len());
}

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
fn s05_ecs_001_reads_frozen_client_wire_and_retains_upstream_scope() {
    let reference: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-special-wire-reference.json"
    ))
    .unwrap();
    let inputs: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-special-wire-inputs.json"
    ))
    .unwrap();
    for (row, input) in reference["rows"]
        .as_array()
        .unwrap()
        .iter()
        .zip(inputs["scenarios"].as_array().unwrap())
    {
        assert_eq!(row["id"], input["id"]);
        let query = Datagram::decode(&decode_hex(row["query_hex"].as_str().unwrap())).unwrap();
        let ecs = query.request_ecs().unwrap().unwrap();
        let source = u8::try_from(row["query_source"].as_u64().unwrap()).unwrap();
        let address: IpAddr = row["query_address"].as_str().unwrap().parse().unwrap();
        assert_eq!(ecs.source_prefix, source);
        assert_eq!(
            ecs.address,
            IpNet::new(address, source).unwrap().trunc().addr()
        );
        assert_eq!(ecs.scope_prefix, 0);

        let mut reply =
            Datagram::decode(&decode_hex(row["response_hex"].as_str().unwrap())).unwrap();
        assert!(reply.is_answer_to(&query));
        assert_eq!(
            reply.ecs_option().unwrap().unwrap().scope_prefix,
            u8::try_from(row["wire_scope"].as_u64().unwrap()).unwrap()
        );
        if row["id"] == "special-exact-source" {
            let original =
                Message::from_vec(&decode_hex(row["response_hex"].as_str().unwrap())).unwrap();
            let upstream_scope =
                u8::try_from(input["entries"][0]["scope"].as_u64().unwrap()).unwrap();
            assert_eq!(upstream_scope, 32);
            reply
                .set_response_ecs(&query, upstream_scope, 1232)
                .unwrap();
            let shaped = Datagram::decode(&reply.encode_public().unwrap()).unwrap();
            let shaped_message = Message::from_vec(&shaped.encode_public().unwrap()).unwrap();
            assert!(shaped.is_answer_to(&query));
            assert_eq!(shaped_message.answers, original.answers);
            assert_eq!(
                shaped.ecs_option().unwrap().unwrap(),
                tdns_wire::datagram::EcsOption {
                    address: ecs.address,
                    source_prefix: source,
                    scope_prefix: upstream_scope,
                }
            );
        }
    }
}

#[test]
fn outgoing_ecs_cap_truncates_address_without_changing_client_query() {
    let reference: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-special-wire-reference.json"
    ))
    .unwrap();
    let wire = decode_hex(reference["rows"][1]["query_hex"].as_str().unwrap());
    let query = Datagram::decode(&wire).unwrap();
    let original = query.encode_internal().unwrap();
    let client = query.request_ecs().unwrap().unwrap();
    assert_eq!(client.source_prefix, 25);

    let upstream = query.with_ecs_source_cap(20).unwrap();
    assert_eq!(
        upstream.request_ecs().unwrap().unwrap(),
        tdns_wire::datagram::EcsOption {
            address: "198.51.96.0".parse().unwrap(),
            source_prefix: 20,
            scope_prefix: 0,
        }
    );
    assert_eq!(upstream.id(), query.id());
    assert_eq!(upstream.single_question(), query.single_question());
    assert_eq!(query.encode_internal().unwrap(), original);
    assert_eq!(
        query
            .with_ecs_source_cap(32)
            .unwrap()
            .encode_internal()
            .unwrap(),
        original
    );
    assert_eq!(
        query
            .with_ecs_source_cap(0)
            .unwrap()
            .request_ecs()
            .unwrap()
            .unwrap()
            .address,
        "0.0.0.0".parse::<IpAddr>().unwrap()
    );
    assert!(matches!(
        query.with_ecs_source_cap(33),
        Err(WireError::InvalidEcs)
    ));

    let mut no_ecs = Message::from_vec(&wire).unwrap();
    no_ecs
        .edns
        .as_mut()
        .unwrap()
        .options_mut()
        .remove(EdnsCode::Subnet);
    let no_ecs = Datagram::decode(&no_ecs.to_vec().unwrap()).unwrap();
    assert!(
        no_ecs
            .with_ecs_source_cap(24)
            .unwrap()
            .request_ecs()
            .unwrap()
            .is_none()
    );

    let mut ipv6 = Message::from_vec(&wire).unwrap();
    ipv6.edns
        .as_mut()
        .unwrap()
        .options_mut()
        .remove(EdnsCode::Subnet);
    ipv6.edns
        .as_mut()
        .unwrap()
        .options_mut()
        .insert(EdnsOption::Subnet(ClientSubnet::new(
            "2001:db8:abcd:1234::".parse().unwrap(),
            64,
            0,
        )));
    let ipv6 = Datagram::decode(&ipv6.to_vec().unwrap()).unwrap();
    let capped = ipv6
        .with_ecs_source_cap(48)
        .unwrap()
        .request_ecs()
        .unwrap()
        .unwrap();
    assert_eq!(capped.address, "2001:db8:abcd::".parse::<IpAddr>().unwrap());
    assert_eq!((capped.source_prefix, capped.scope_prefix), (48, 0));
    assert!(matches!(
        ipv6.with_ecs_source_cap(129),
        Err(WireError::InvalidEcs)
    ));
}

#[test]
fn ecs_refusal_retry_removes_only_subnet_option() {
    let reference: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-special-wire-reference.json"
    ))
    .unwrap();
    let wire = decode_hex(reference["rows"][0]["query_hex"].as_str().unwrap());
    let mut message = Message::from_vec(&wire).unwrap();
    let edns = message.edns.as_mut().unwrap();
    edns.set_dnssec_ok(true);
    edns.options_mut()
        .insert(EdnsOption::Unknown(65001, vec![1, 2, 3]));
    let query = Datagram::decode(&message.to_vec().unwrap()).unwrap();
    let original = query.encode_internal().unwrap();
    let retry = query.without_request_ecs().unwrap();
    assert!(retry.request_ecs().unwrap().is_none());
    assert_eq!(retry.id(), query.id());
    assert_eq!(retry.single_question(), query.single_question());
    let decoded = Message::from_vec(&retry.encode_internal().unwrap()).unwrap();
    let edns = decoded.edns.as_ref().unwrap();
    assert!(edns.flags().dnssec_ok);
    assert_eq!(
        edns.options().get(EdnsCode::Unknown(65001)),
        Some(&EdnsOption::Unknown(65001, vec![1, 2, 3]))
    );
    assert_eq!(query.encode_internal().unwrap(), original);
    assert_eq!(
        retry
            .without_request_ecs()
            .unwrap()
            .encode_internal()
            .unwrap(),
        retry.encode_internal().unwrap()
    );
}

#[test]
fn ecs_wire_boundary_rejects_duplicate_noncanonical_and_nonzero_query_scope() {
    let reference: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-special-wire-reference.json"
    ))
    .unwrap();
    let wire = decode_hex(reference["rows"][0]["query_hex"].as_str().unwrap());
    let mut duplicate = Message::from_vec(&wire).unwrap();
    duplicate
        .edns
        .as_mut()
        .unwrap()
        .options_mut()
        .insert(EdnsOption::Subnet(ClientSubnet::new(
            "198.51.100.0".parse().unwrap(),
            24,
            0,
        )));
    let duplicate = Datagram::decode(&duplicate.to_vec().unwrap()).unwrap();
    assert_eq!(duplicate.request_ecs(), Err(WireError::DuplicateEcs));

    let mut noncanonical = Message::from_vec(&wire).unwrap();
    noncanonical
        .edns
        .as_mut()
        .unwrap()
        .options_mut()
        .remove(EdnsCode::Subnet);
    noncanonical
        .edns
        .as_mut()
        .unwrap()
        .options_mut()
        .insert(EdnsOption::Subnet(ClientSubnet::new(
            "198.51.100.1".parse().unwrap(),
            25,
            0,
        )));
    let noncanonical = Datagram::decode(&noncanonical.to_vec().unwrap()).unwrap();
    assert_eq!(noncanonical.request_ecs(), Err(WireError::InvalidEcs));

    let mut nonzero_scope = Message::from_vec(&wire).unwrap();
    nonzero_scope
        .edns
        .as_mut()
        .unwrap()
        .options_mut()
        .remove(EdnsCode::Subnet);
    nonzero_scope
        .edns
        .as_mut()
        .unwrap()
        .options_mut()
        .insert(EdnsOption::Subnet(ClientSubnet::new(
            "198.51.100.0".parse().unwrap(),
            24,
            24,
        )));
    let nonzero_scope = Datagram::decode(&nonzero_scope.to_vec().unwrap()).unwrap();
    assert_eq!(nonzero_scope.request_ecs(), Err(WireError::InvalidEcs));
}

#[test]
fn ecs_response_scope_requires_the_matching_client_question() {
    let reference: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-special-wire-reference.json"
    ))
    .unwrap();
    let first = &reference["rows"][0];
    let second = &reference["rows"][1];
    let query = Datagram::decode(&decode_hex(first["query_hex"].as_str().unwrap())).unwrap();
    let mut other_reply =
        Datagram::decode(&decode_hex(second["response_hex"].as_str().unwrap())).unwrap();
    let before = other_reply.encode_public().unwrap();
    assert_eq!(
        other_reply.set_response_ecs(&query, 32, 1232),
        Err(WireError::InvalidMessage)
    );
    assert_eq!(other_reply.encode_public().unwrap(), before);
}

#[test]
fn ecs_wire_boundary_rejects_surplus_address_bytes_hidden_by_typed_decode() {
    let reference: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-special-wire-reference.json"
    ))
    .unwrap();
    let mut wire = decode_hex(reference["rows"][0]["query_hex"].as_str().unwrap());
    let size = wire.len();
    assert_eq!(&wire[size - 13..size - 11], &[0, 11]);
    assert_eq!(&wire[size - 9..size - 7], &[0, 7]);
    wire[size - 12] = 12;
    wire[size - 8] = 8;
    wire.push(0);
    assert!(Message::from_vec(&wire).is_ok());
    assert!(matches!(
        Datagram::decode(&wire),
        Err(WireError::InvalidEcs)
    ));
}

#[test]
fn s05_ecs_001_cached_unsigned_a_rebinds_client_id_ttl_and_scope() {
    let reference: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-special-wire-reference.json"
    ))
    .unwrap();
    let row = &reference["rows"][0];
    let query_wire = decode_hex(row["query_hex"].as_str().unwrap());
    let original_query = Datagram::decode(&query_wire).unwrap();
    let original_reply =
        Datagram::decode(&decode_hex(row["response_hex"].as_str().unwrap())).unwrap();
    assert_eq!(
        original_reply.cacheable_unsigned_a_ttl(&original_query),
        Some(120)
    );

    let mut next = Message::from_vec(&query_wire).unwrap();
    next.metadata.id = 30000;
    let next_query = Datagram::decode(&next.to_vec().unwrap()).unwrap();
    let mut warm = original_reply
        .rebind_cached_unsigned_a(&original_query, &next_query, 3, 1232)
        .unwrap();
    warm.set_response_ecs(&next_query, 32, 1232).unwrap();
    assert!(warm.is_answer_to(&next_query));
    assert_eq!(warm.ecs_option().unwrap().unwrap().scope_prefix, 32);
    let decoded = Message::from_vec(&warm.encode_public().unwrap()).unwrap();
    assert_eq!(decoded.metadata.id, 30000);
    assert_eq!(decoded.answers[0].ttl, 117);
    assert_eq!(
        decoded.answers[0].data,
        Message::from_vec(&decode_hex(row["response_hex"].as_str().unwrap()))
            .unwrap()
            .answers[0]
            .data
    );
    assert!(!decoded.metadata.authoritative);
    assert!(decoded.metadata.recursion_available);
    assert!(!decoded.metadata.authentic_data);
    assert!(
        original_reply
            .rebind_cached_unsigned_a(&original_query, &next_query, 120, 1232)
            .is_none()
    );
}

#[test]
fn shared_unsigned_a_rebinds_only_an_identical_query_with_a_new_id() {
    let reference: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-special-wire-reference.json"
    ))
    .unwrap();
    let row = &reference["rows"][0];
    let query_wire = decode_hex(row["query_hex"].as_str().unwrap());
    let original = Datagram::decode(&query_wire).unwrap();
    let response = Datagram::decode(&decode_hex(row["response_hex"].as_str().unwrap())).unwrap();
    let mut next = Message::from_vec(&query_wire).unwrap();
    next.metadata.id = next.metadata.id.wrapping_add(1);
    let next_query = Datagram::decode(&next.to_vec().unwrap()).unwrap();
    let rebound = response
        .rebind_shared_unsigned_a(&original, &next_query)
        .unwrap();
    assert!(rebound.is_answer_to(&next_query));
    assert_eq!(response.id(), original.id());

    next.edns.as_mut().unwrap().set_max_payload(1400);
    let changed_edns = Datagram::decode(&next.to_vec().unwrap()).unwrap();
    assert!(
        response
            .rebind_shared_unsigned_a(&original, &changed_edns)
            .is_none()
    );
    assert_eq!(
        original.unsigned_a_sharing_key_at_limit(1232).unwrap(),
        changed_edns.unsigned_a_sharing_key_at_limit(1232).unwrap()
    );
    let normalized = response
        .rebind_shared_unsigned_a_at_limit(&original, &changed_edns, 1232)
        .unwrap();
    assert!(normalized.is_answer_to(&changed_edns));
    let normalized_wire = normalized.encode_public().unwrap();
    assert_eq!(
        Message::from_vec(&normalized_wire)
            .unwrap()
            .edns
            .unwrap()
            .max_payload(),
        1232
    );
    next.edns.as_mut().unwrap().set_max_payload(1200);
    let smaller_edns = Datagram::decode(&next.to_vec().unwrap()).unwrap();
    assert_ne!(
        original.unsigned_a_sharing_key_at_limit(1232).unwrap(),
        smaller_edns.unsigned_a_sharing_key_at_limit(1232).unwrap()
    );
    assert!(
        response
            .rebind_shared_unsigned_a_at_limit(&original, &smaller_edns, 1232)
            .is_none()
    );
    next.edns.as_mut().unwrap().set_max_payload(1232);
    next.edns
        .as_mut()
        .unwrap()
        .options_mut()
        .insert(EdnsOption::Unknown(65000, vec![1]));
    let changed_option = Datagram::decode(&next.to_vec().unwrap()).unwrap();
    assert!(
        response
            .rebind_shared_unsigned_a_at_limit(&original, &changed_option, 1232)
            .is_none()
    );
    next.edns
        .as_mut()
        .unwrap()
        .options_mut()
        .remove(EdnsCode::Unknown(65000));
    next.edns.as_mut().unwrap().set_dnssec_ok(true);
    let dnssec_query = Datagram::decode(&next.to_vec().unwrap()).unwrap();
    assert!(
        response
            .rebind_shared_unsigned_a(&original, &dnssec_query)
            .is_none()
    );
    assert!(
        response
            .rebind_shared_unsigned_a_at_limit(&original, &dnssec_query, 1232)
            .is_none()
    );
}

#[test]
fn cached_unsigned_a_rejects_client_validation_mode_changes() {
    let reference: Value = serde_json::from_str(include_str!(
        "../../../evidence/s05/resolver-ecs-special-wire-reference.json"
    ))
    .unwrap();
    let row = &reference["rows"][0];
    let query_wire = decode_hex(row["query_hex"].as_str().unwrap());
    let original_query = Datagram::decode(&query_wire).unwrap();
    let original_reply =
        Datagram::decode(&decode_hex(row["response_hex"].as_str().unwrap())).unwrap();
    let mut cd = Message::from_vec(&query_wire).unwrap();
    cd.metadata.checking_disabled = true;
    let cd = Datagram::decode(&cd.to_vec().unwrap()).unwrap();
    assert!(
        original_reply
            .rebind_cached_unsigned_a(&original_query, &cd, 0, 1232)
            .is_none()
    );
    let mut do_query = Message::from_vec(&query_wire).unwrap();
    do_query.edns.as_mut().unwrap().set_dnssec_ok(true);
    let do_query = Datagram::decode(&do_query.to_vec().unwrap()).unwrap();
    assert!(
        original_reply
            .rebind_cached_unsigned_a(&original_query, &do_query, 0, 1232)
            .is_none()
    );

    let mut wrong_ecs =
        Message::from_vec(&decode_hex(row["response_hex"].as_str().unwrap())).unwrap();
    wrong_ecs
        .edns
        .as_mut()
        .unwrap()
        .options_mut()
        .remove(EdnsCode::Subnet);
    wrong_ecs
        .edns
        .as_mut()
        .unwrap()
        .options_mut()
        .insert(EdnsOption::Subnet(ClientSubnet::new(
            "198.51.101.0".parse().unwrap(),
            24,
            32,
        )));
    let wrong_ecs = Datagram::decode(&wrong_ecs.to_vec().unwrap()).unwrap();
    assert_eq!(wrong_ecs.cacheable_unsigned_a_ttl(&original_query), None);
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
fn s02_wire_malformed_001_bounded_mutations_do_not_panic_the_decoder() {
    let seeds = [
        fixture_soa("probe", true).response,
        fixture_soa("probe", false).response,
        exact_size_txt(513, Some(400)),
    ];
    for packet in seeds {
        assert!(Datagram::decode(&packet).is_ok());
        for index in 0..packet.len() {
            for mask in [0x01, 0x80, 0xff] {
                let mut mutated = packet.clone();
                mutated[index] ^= mask;
                let _ = Datagram::decode(&mutated);
            }
            let mut deleted = packet.clone();
            deleted.remove(index);
            let _ = Datagram::decode(&deleted);

            for byte in [0, 0xc0, 0xff] {
                let mut inserted = packet.clone();
                inserted.insert(index, byte);
                let _ = Datagram::decode(&inserted);
            }
        }
    }
}

#[test]
fn s01_resource_001_rounding_to_zero_does_not_expire_a_live_a_or_negative_soa() {
    use hickory_proto::rr::rdata::SOA;
    use std::time::Duration;

    let name = Name::from_ascii("ttl.example.").unwrap();
    let mut query = Message::query();
    query.add_query(Query::query(name.clone(), RecordType::A));
    let request = Datagram::decode(&query.to_vec().unwrap()).unwrap();
    let mut message = Message::response(query.metadata.id, OpCode::Query);
    message.add_query(query.queries[0].clone());
    message.add_answer(Record::from_rdata(
        name.clone(),
        1,
        RData::A(A([192, 0, 2, 46].into())),
    ));
    let positive = Datagram::decode(&message.to_vec().unwrap()).unwrap();
    message.answers.clear();
    message.add_authority(Record::from_rdata(
        name.clone(),
        60,
        RData::SOA(SOA::new(name.clone(), name, 1, 60, 60, 600, 1)),
    ));
    let negative = Datagram::decode(&message.to_vec().unwrap()).unwrap();

    for (millis, expected) in [(499, Some(1)), (500, Some(0)), (999, Some(0)), (1000, None)] {
        let age = Duration::from_millis(millis);
        let rebound = positive.rebind_cached_unsigned_a_after(&request, &request, age, 1232);
        let denial = negative.rebind_cached_unsigned_negative_after(&request, &request, age, 1232);
        let decode = |reply: Datagram| Message::from_vec(&reply.encode_public().unwrap()).unwrap();
        assert_eq!(rebound.map(decode).map(|r| r.answers[0].ttl), expected);
        assert_eq!(denial.map(decode).map(|r| r.authorities[0].ttl), expected);
    }
}

#[test]
fn s03_udp_002_rejects_bad_limits_mismatches_and_private_glue_before_retry() {
    let mut query = Message::query();
    query.add_query(Query::query(
        Name::from_ascii("mx.test.").unwrap(),
        RecordType::MX,
    ));
    let request = Datagram::decode(&query.to_vec().unwrap()).unwrap();
    let mut reply = query.clone();
    reply.metadata.message_type = MessageType::Response;
    let answer = Datagram::decode(&reply.to_vec().unwrap()).unwrap();
    assert_eq!(
        answer.encode_public_udp(&request, 511),
        Err(WireError::InvalidUdpLimit)
    );
    query.metadata.id ^= 1;
    let mismatch = Datagram::decode(&query.to_vec().unwrap()).unwrap();
    assert_eq!(
        answer.encode_public_udp(&mismatch, 512),
        Err(WireError::InvalidMessage)
    );

    for code in [65_280, 65_281, 65_282] {
        let mut packet = reply.to_vec().unwrap();
        packet[11] = 1;
        put_rr(&mut packet, "mx.test", code, &[1; 512]);
        let private = Datagram::decode(&packet).unwrap();
        assert_eq!(
            private.encode_public_udp(&request, 512),
            Err(WireError::PrivateRecord(
                PrivateType::from_code(code).unwrap()
            ))
        );
    }
}

#[test]
fn unsigned_aaaa_cache_rebinds_positive_and_soa_negative_answers() {
    use hickory_proto::rr::rdata::{AAAA, SOA};
    use std::{net::Ipv6Addr, time::Duration};

    let name = Name::from_ascii("address.example.").unwrap();
    let mut query = Message::query();
    query.add_query(Query::query(name.clone(), RecordType::AAAA));
    let request = Datagram::decode(&query.to_vec().unwrap()).unwrap();
    assert!(request.eligible_unsigned_address_cache_query());
    assert!(!request.eligible_unsigned_a_cache_query());

    let mut positive = Message::response(query.metadata.id, OpCode::Query);
    positive.add_query(query.queries[0].clone());
    positive.add_answer(Record::from_rdata(
        name.clone(),
        60,
        RData::AAAA(AAAA(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 46))),
    ));
    let positive = Datagram::decode(&positive.to_vec().unwrap()).unwrap();
    assert_eq!(positive.cacheable_unsigned_address_ttl(&request), Some(60));
    assert_eq!(positive.cacheable_unsigned_a_ttl(&request), None);

    let mut next = query.clone();
    next.metadata.id = next.metadata.id.wrapping_add(1);
    let next = Datagram::decode(&next.to_vec().unwrap()).unwrap();
    let rebound = positive
        .rebind_cached_unsigned_address_after(&request, &next, Duration::from_secs(3), 1232)
        .unwrap();
    let rebound = Message::from_vec(&rebound.encode_public().unwrap()).unwrap();
    assert_eq!(rebound.metadata.id, next.id());
    assert_eq!(rebound.answers[0].ttl, 57);
    assert!(matches!(rebound.answers[0].data, RData::AAAA(_)));

    let mut negative = Message::response(query.metadata.id, OpCode::Query);
    negative.metadata.response_code = ResponseCode::NXDomain;
    negative.add_query(query.queries[0].clone());
    negative.add_authority(Record::from_rdata(
        name.clone(),
        60,
        RData::SOA(SOA::new(
            name.clone(),
            Name::from_ascii("hostmaster.address.example.").unwrap(),
            1,
            60,
            60,
            600,
            60,
        )),
    ));
    let negative = Datagram::decode(&negative.to_vec().unwrap()).unwrap();
    assert_eq!(
        negative.cacheable_unsigned_negative_address_ttl(&request),
        Some(60)
    );
    let rebound = negative
        .rebind_cached_unsigned_negative_address_after(
            &request,
            &next,
            Duration::from_secs(3),
            1232,
        )
        .unwrap();
    let rebound = Message::from_vec(&rebound.encode_public().unwrap()).unwrap();
    assert_eq!(rebound.metadata.id, next.id());
    assert_eq!(rebound.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(rebound.authorities[0].ttl, 57);
}
