#![no_main]

use hickory_proto::op::{Edns, Message, MessageType};
use hickory_proto::rr::RecordType;
use hickory_proto::rr::rdata::opt::EdnsCode;
use libfuzzer_sys::fuzz_target;
use tdns_wire::datagram::{Datagram, WireError};

// Vary EDNS presence, the offered size and the server cap independently of
// the response. Build a matching query so mutations reach the public encoder.
fuzz_target!(|input: &[u8]| {
    let [flags, offer_hi, offer_lo, cap_hi, cap_lo, response @ ..] = input else {
        return;
    };
    let has_edns = flags & 1 != 0;
    let offered = u16::from_be_bytes([*offer_hi, *offer_lo]);
    let raw_cap = u16::from_be_bytes([*cap_hi, *cap_lo]);
    let cap = raw_cap.max(512);
    let limit = if has_edns {
        offered.max(512).min(cap)
    } else {
        512
    };

    let Ok(answer) = Datagram::decode(response) else {
        return;
    };
    let Ok(decoded) = Message::from_vec(response) else {
        return;
    };
    let [question] = decoded.queries.as_slice() else {
        return;
    };
    let mut query = Message::new(
        decoded.metadata.id,
        MessageType::Query,
        decoded.metadata.op_code,
    );
    query.add_query(question.clone());
    if has_edns {
        let mut edns = Edns::new();
        edns.set_max_payload(offered);
        query.set_edns(edns);
    }
    let request = Datagram::decode(&query.to_vec().unwrap()).unwrap();
    if raw_cap < 512 {
        assert_eq!(
            answer.encode_public_udp(&request, raw_cap),
            Err(WireError::InvalidUdpLimit)
        );
    }
    if !answer.is_answer_to(&request) {
        assert_eq!(
            answer.encode_public_udp(&request, cap),
            Err(WireError::InvalidMessage)
        );
        return;
    }
    let full = match answer.encode_public() {
        Ok(full) => full,
        Err(error @ (WireError::PrivateRecord(_) | WireError::SignedMessage)) => {
            assert_eq!(answer.encode_public_udp(&request, cap), Err(error));
            return;
        }
        Err(_) => return,
    };

    let wire = answer.encode_public_udp(&request, cap).unwrap();
    assert!(wire.len() <= usize::from(limit));
    if full.len() <= usize::from(limit) {
        assert_eq!(
            wire,
            full,
            "complete response changed despite fitting UDP budget: full={}, budget={}, offer={}, cap={}",
            full.len(),
            limit,
            offered,
            cap,
        );
    }
    let parsed = Message::from_vec(&wire).unwrap();
    assert_eq!(parsed.metadata.id, decoded.metadata.id);
    assert_eq!(parsed.metadata.message_type, MessageType::Response);
    assert_eq!(parsed.metadata.op_code, decoded.metadata.op_code);
    assert_eq!(parsed.queries, decoded.queries);

    assert!(!decoded.metadata.truncation || parsed.metadata.truncation);
    if full.len() <= usize::from(limit) {
        return;
    }

    // Use the ordinary library writer on each allowable complete response.
    // Comparing wire bytes also checks TTLs and duplicate EDNS options, which
    // are not fully covered by record and option equality.
    let service = matches!(
        question.query_type,
        RecordType::MX | RecordType::SRV | RecordType::SVCB | RecordType::HTTPS
    );
    let mut expected = decoded;
    let ede = EdnsCode::Unknown(15);
    if let Some(opt) = expected.edns.as_mut()
        && opt.options().get(ede).is_some()
    {
        opt.options_mut().remove(ede);
        expected.metadata.truncation = true;
        let stripped = expected.to_vec().unwrap();
        if stripped.len() <= usize::from(limit) {
            assert_eq!(wire, stripped);
            return;
        }
    }
    if service && !expected.additionals.is_empty() {
        expected.additionals.clear();
        let essential = expected.to_vec().unwrap();
        if essential.len() <= usize::from(limit) {
            assert_eq!(wire, essential);
            return;
        }
    }
    expected.metadata.truncation = true;
    expected.answers.clear();
    expected.authorities.clear();
    expected.additionals.clear();
    expected.edns = has_edns.then(|| {
        let mut edns = Edns::new();
        edns.set_max_payload(cap);
        edns
    });
    assert_eq!(wire, expected.to_vec().unwrap());
});
