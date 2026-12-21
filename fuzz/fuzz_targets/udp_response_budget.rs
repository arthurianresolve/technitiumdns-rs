#![no_main]

use hickory_proto::op::{Edns, Message, MessageType};
use libfuzzer_sys::fuzz_target;
use tdns_wire::datagram::Datagram;

// Vary EDNS presence, the offered size and the server cap independently of
// the response. Build a matching query so mutations reach the public encoder.
fuzz_target!(|input: &[u8]| {
    let [flags, offer_hi, offer_lo, cap_hi, cap_lo, response @ ..] = input else {
        return;
    };
    let has_edns = flags & 1 != 0;
    let offered = u16::from_be_bytes([*offer_hi, *offer_lo]);
    let cap = u16::from_be_bytes([*cap_hi, *cap_lo]).max(512);
    let limit = if has_edns {
        offered.max(512).min(cap)
    } else {
        512
    };

    let Ok(decoded) = Message::from_vec(response) else {
        return;
    };
    let [question] = decoded.queries.as_slice() else {
        return;
    };
    let Ok(answer) = Datagram::decode(response) else {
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
    if !answer.is_answer_to(&request) {
        return;
    }
    let Ok(full) = answer.encode_public() else {
        return;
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

    // Budgeting either preserves whole answer/authority sections or emits a
    // truncated reply with both cleared. EDE removal can set TC on its own.
    let keeps_sections =
        parsed.answers == decoded.answers && parsed.authorities == decoded.authorities;
    let clears_with_tc =
        parsed.metadata.truncation && parsed.answers.is_empty() && parsed.authorities.is_empty();
    assert!(keeps_sections || clears_with_tc);
    assert!(!decoded.metadata.truncation || parsed.metadata.truncation);

    if full.len() > usize::from(limit) && !parsed.metadata.truncation {
        // Removing glue may fit a service reply without setting TC.
        assert!(parsed.additionals.is_empty());
        assert_eq!(parsed.edns, decoded.edns);
    }
});
