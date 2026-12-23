//! Public component/API witnesses; no daemon coverage or infeasibility approval.

use hickory_proto::{
    op::{Edns, Message, MessageType, OpCode, Query},
    rr::{
        Name, RData, Record, RecordType,
        rdata::A,
        rdata::opt::{ClientSubnet, EdnsCode, EdnsOption, OPT},
    },
};
use std::{env, net::Ipv4Addr, process};
use tdns_wire::datagram::{Datagram, ResponseCode};

const SUBNET: &[u8] = &[0, 1, 24, 0, 192, 0, 2];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn diagnostics(packet: &Datagram) -> String {
    let values: Vec<_> = packet
        .response_ede()
        .map(|data| format!("\"{}\"", hex(data)))
        .collect();
    format!("[{}]", values.join(","))
}

fn message(kind: MessageType) -> Message {
    let mut packet = Message::new(0x5e07, kind, OpCode::Query);
    packet.metadata.recursion_desired = true;
    packet.metadata.recursion_available = kind == MessageType::Response;
    packet.add_query(Query::query(
        Name::from_ascii("a.forward.example.").unwrap(),
        RecordType::A,
    ));
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    packet.edns = Some(edns);
    packet
}

fn key_kind(code: EdnsCode) -> &'static str {
    if matches!(code, EdnsCode::Unknown(_)) {
        "unknown"
    } else {
        "known"
    }
}

fn component(case: &str, key: EdnsCode, option: EdnsOption) {
    let derived = EdnsCode::from(&option);
    let unknown = matches!(option, EdnsOption::Unknown(..));
    let short = if let EdnsOption::Unknown(_, data) = &option {
        (data.len() < 2).to_string()
    } else {
        "null".into()
    };
    // This is a declared component predicate model, not the daemon decision.
    let non_ede = key != EdnsCode::Unknown(15);
    let negated_macro = !matches!(&option, EdnsOption::Unknown(15, data) if data.len() < 2);
    let mut packet = message(MessageType::Response);
    *packet.edns.as_mut().unwrap().options_mut() = OPT::new(vec![(key, option)]);
    let wire = packet.to_vec().unwrap();
    let mut wrapped = Datagram::decode(&wire).unwrap();
    let before = diagnostics(&wrapped);
    wrapped.discard_malformed_response_ede();
    println!(
        r#"{{"case":"{case}","component":{{"key":{},"key_kind":"{}","derived":{},"derived_kind":"{}","coherent":{},"unknown":{unknown},"short":{short},"non_ede":{non_ede},"negated_macro":{negated_macro},"retained":{}}},"wire_hex":"{}","before_ede":{before},"after_ede":{},"filtered_hex":"{}"}}"#,
        u16::from(key),
        key_kind(key),
        u16::from(derived),
        key_kind(derived),
        key == derived,
        non_ede || negated_macro,
        hex(&wire),
        diagnostics(&wrapped),
        hex(&wrapped.encode_internal().unwrap())
    );
}

fn all_codes(case: &str) {
    let mut conversion_failures = Vec::new();
    let mut decoded_key_mismatches = Vec::new();
    let mut insert_key_mismatches = Vec::new();
    let mut subnet_variant_countermodels = Vec::new();
    let mut typed_subnet = 0;
    let mut typed_nsid = 0;
    let mut decoded_codes = 0;
    let mut inserted_codes = 0;
    for raw in 0..=u16::MAX {
        decoded_codes += 1;
        let code = EdnsCode::from(raw);
        let data = if raw == 8 { SUBNET } else { &[0, 15] };
        match EdnsOption::try_from((code, data)) {
            Ok(value) => {
                if EdnsCode::from(&value) != code {
                    decoded_key_mismatches.push(raw);
                }
                typed_subnet += u32::from(matches!(value, EdnsOption::Subnet(_)));
                typed_nsid += u32::from(matches!(value, EdnsOption::NSID(_)));
            }
            Err(_) => conversion_failures.push(raw),
        }
        let mut options = OPT::default();
        options.insert(EdnsOption::Unknown(raw, vec![0, 15]));
        inserted_codes += 1;
        let [(key, value)] = options.options.as_slice() else {
            panic!("insert did not create one tuple");
        };
        if *key != EdnsCode::from(value) {
            insert_key_mismatches.push(raw);
        }
        if *key == EdnsCode::Subnet && !matches!(value, EdnsOption::Subnet(_)) {
            subnet_variant_countermodels.push(raw);
        }
    }
    println!(
        r#"{{"case":"{case}","decoded_codes":{decoded_codes},"conversion_failures":{conversion_failures:?},"decoded_key_mismatches":{decoded_key_mismatches:?},"inserted_codes":{inserted_codes},"insert_key_mismatches":{insert_key_mismatches:?},"subnet_variant_countermodels":{subnet_variant_countermodels:?},"typed_subnet":{typed_subnet},"typed_nsid":{typed_nsid}}}"#
    );
}

fn main() {
    let case = env::args().nth(1).unwrap_or_default();
    match case.as_str() {
        "component/key-16-value-15" => component(
            &case,
            EdnsCode::Unknown(16),
            EdnsOption::Unknown(15, vec![0]),
        ),
        "component/key-15-value-16" => component(
            &case,
            EdnsCode::Unknown(15),
            EdnsOption::Unknown(16, vec![0]),
        ),
        "component/key-15-subnet" => component(
            &case,
            EdnsCode::Unknown(15),
            EdnsOption::Subnet(ClientSubnet::new(Ipv4Addr::new(192, 0, 2, 0).into(), 24, 0)),
        ),
        "component/coherent-short" => component(
            &case,
            EdnsCode::Unknown(15),
            EdnsOption::Unknown(15, vec![0]),
        ),
        "component/alias-3" => component(
            &case,
            EdnsCode::Unknown(3),
            EdnsOption::Unknown(3, vec![0, 15]),
        ),
        "component/all-codes" => all_codes(&case),
        "api/reply-code-8"
        | "api/append-code-8"
        | "api/reject-short-append"
        | "api/record-replacement" => {
            let query = Datagram::decode(&message(MessageType::Query).to_vec().unwrap()).unwrap();
            let mut answer =
                if matches!(case.as_str(), "api/reply-code-8" | "api/record-replacement") {
                    query.reply_with_ede(ResponseCode::NoError, true, 1232, 8, "")
                } else {
                    query.reply(ResponseCode::NoError, true, 1232)
                };
            let error = if case == "api/reject-short-append" {
                format!("\"{:?}\"", answer.append_response_ede(&[0]).unwrap_err())
            } else {
                if case == "api/append-code-8" {
                    answer.append_response_ede(&[0, 8]).unwrap();
                }
                "null".into()
            };
            let before = diagnostics(&answer);
            if case == "api/record-replacement" {
                let record = Record::from_rdata(
                    Name::from_ascii("a.forward.example.").unwrap(),
                    60,
                    RData::A(A(Ipv4Addr::new(192, 0, 2, 53))),
                );
                answer = answer.with_zone_records(false, vec![record], Vec::new(), Vec::new());
            }
            answer.discard_malformed_response_ede();
            println!(
                r#"{{"case":"{case}","before_ede":{before},"after_ede":{},"error":{error},"wire_hex":"{}"}}"#,
                diagnostics(&answer),
                hex(&answer.encode_internal().unwrap())
            );
        }
        "api/padding" => {
            let query = Datagram::decode(&message(MessageType::Query).to_vec().unwrap()).unwrap();
            let wire = query
                .encode_encrypted_query_with_padding()
                .unwrap()
                .unwrap();
            let mut padded = Datagram::decode(&wire).unwrap();
            padded.discard_malformed_response_ede();
            println!(
                r#"{{"case":"{case}","wire_hex":"{}","filtered_hex":"{}","ede":{}}}"#,
                hex(&wire),
                hex(&padded.encode_internal().unwrap()),
                diagnostics(&padded)
            );
        }
        _ => {
            eprintln!("unknown EDNS coherence witness");
            process::exit(2);
        }
    }
}
