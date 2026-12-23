//! Safe-API witnesses. This program supplies no daemon coverage or infeasibility approval.

use hickory_proto::{
    op::{Edns, Message, MessageType, OpCode, Query},
    rr::{
        Name, RecordType,
        rdata::opt::{EdnsCode, EdnsOption, OPT},
    },
};
use std::{env, process};
use tdns_wire::datagram::{Datagram, EcsOption, ResponseCode};

const QUERY: &str = "530101000001000000000001016107666f7277617264076578616d706c65000001000100002904d000000000000b0008000700011800c00002";

fn unhex(value: &str) -> Vec<u8> {
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|part| u8::from_str_radix(str::from_utf8(part).unwrap(), 16).unwrap())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn ecs(value: Option<EcsOption>) -> String {
    value.map_or_else(
        || "null".into(),
        |value| {
            format!(
                r#"{{"address":"{}","source_prefix":{},"scope_prefix":{}}}"#,
                value.address, value.source_prefix, value.scope_prefix
            )
        },
    )
}

fn countermodel(code: u16) {
    let mut message = Message::new(0x5301, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii("a.forward.example.").unwrap(),
        RecordType::A,
    ));
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    *edns.options_mut() = OPT::new(vec![(
        EdnsCode::Subnet,
        EdnsOption::Unknown(code, vec![0, 1, 24, 0, 192, 0, 2]),
    )]);
    let matches = |edns: &Edns| {
        matches!(
            edns.options().get_all(EdnsCode::Subnet).as_slice(),
            [EdnsOption::Subnet(_)]
        )
    };
    let component_match = matches(&edns);
    let component_clone_match = matches(&edns.clone());
    message.edns = Some(edns);
    let wire = message.to_vec().unwrap();
    assert_eq!(wire, unhex(QUERY));
    let packet = Datagram::decode(&wire).unwrap();
    println!(
        r#"{{"case":"component/unknown-{code}","component_pattern":{component_match},"component_clone_pattern":{component_clone_match},"wire_hex":"{}","ecs":{},"clone_ecs":{}}}"#,
        hex(&wire),
        ecs(packet.request_ecs().unwrap()),
        ecs(packet.clone().request_ecs().unwrap())
    );
}

fn main() {
    let case = env::args().nth(1).unwrap_or_default();
    match case.as_str() {
        "component/unknown-8" => countermodel(8),
        "component/unknown-15" => countermodel(15),
        "policy/fresh-query" => {
            let packet = Datagram::decode(&unhex(QUERY)).unwrap();
            let target = Name::from_ascii("b.forward.example.").unwrap();
            let query = packet.cname_policy_query(&target, 1232).unwrap();
            println!(
                r#"{{"case":"{case}","ecs":{},"wire_hex":"{}"}}"#,
                ecs(query.request_ecs().unwrap()),
                hex(&query.encode_internal().unwrap())
            );
        }
        "policy/transferred-ecs" => {
            let query = Datagram::decode(&unhex(QUERY)).unwrap();
            let mut answer = query.reply(ResponseCode::NoError, true, 1232);
            answer.set_response_ecs(&query, 0, 1232).unwrap();
            let result = query.cname_block_reply(&answer, 0, answer.clone(), 1232);
            println!(
                r#"{{"case":"{case}","ecs":{},"wire_hex":"{}"}}"#,
                ecs(result.ecs_option().unwrap()),
                hex(&result.encode_internal().unwrap())
            );
        }
        _ => {
            eprintln!("unknown construction witness");
            process::exit(2);
        }
    }
}
