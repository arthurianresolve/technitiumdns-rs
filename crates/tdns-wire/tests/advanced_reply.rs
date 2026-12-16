use std::net::{Ipv4Addr, Ipv6Addr};

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::opt::EdnsCode;
use hickory_proto::rr::{Name, RData};
use tdns_wire::datagram::{BlockingMode, BlockingSoa, Datagram, RecordType, ResponseCode};

const RULE_LABELS: usize = 4; // policy.lab.example.com

fn question(kind: RecordType, edns: bool) -> Datagram {
    let mut message = Message::new(700, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii("policy.lab.example.com.").unwrap(),
        kind,
    ));
    if edns {
        message.edns = Some(Edns::new());
    }
    Datagram::decode(&message.to_vec().unwrap()).unwrap()
}

fn observe(
    mode: &BlockingMode,
    kind: RecordType,
    edns: bool,
    report: Option<&str>,
    recursion_available: bool,
) -> Message {
    let soa = BlockingSoa::new("fixture.example", 30).unwrap();
    let reply = soa
        .advanced_reply(
            &question(kind, edns),
            RULE_LABELS,
            mode,
            recursion_available,
            1232,
            report.map(str::to_owned),
        )
        .unwrap();
    Message::from_vec(&reply.encode_public().unwrap()).unwrap()
}

fn addresses(ipv4: &[Ipv4Addr], ipv6: &[Ipv6Addr]) -> BlockingMode {
    BlockingMode::Addresses {
        ipv4: ipv4.to_vec(),
        ipv6: ipv6.to_vec(),
    }
}

fn assert_bare(reply: &Message, label: &str) {
    assert_eq!(
        reply.metadata.response_code,
        ResponseCode::NoError,
        "{label}"
    );
    assert!(reply.answers.is_empty(), "{label}: answers");
    assert!(reply.authorities.is_empty(), "{label}: authority");
}

#[test]
fn populated_a_query_returns_the_configured_address() {
    // Positive control: the observer can see an answer when one exists.
    let mode = addresses(&[Ipv4Addr::new(192, 0, 2, 77)], &[]);
    let reply = observe(&mode, RecordType::A, false, None, false);
    assert_eq!(reply.answers.len(), 1);
    assert!(matches!(reply.answers[0].data, RData::A(a) if a.0 == Ipv4Addr::new(192, 0, 2, 77)));
}

#[test]
fn other_types_keep_the_authority_soa_with_empty_lists() {
    // Positive control: a missing SOA on A and AAAA is not a general property of the reply.
    let mode = addresses(&[], &[]);
    for kind in [RecordType::MX, RecordType::TXT] {
        let reply = observe(&mode, kind, false, None, false);
        assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
        assert!(reply.answers.is_empty());
        assert_eq!(reply.authorities.len(), 1, "{kind}");
        assert!(matches!(reply.authorities[0].data, RData::SOA(_)));
    }
}

#[test]
fn empty_lists_give_a_bare_noerror_for_a_and_aaaa() {
    let mode = addresses(&[], &[]);
    for kind in [RecordType::A, RecordType::AAAA] {
        for edns in [false, true] {
            assert_bare(
                &observe(&mode, kind, edns, None, false),
                &format!("{kind} edns={edns}"),
            );
        }
    }
}

#[test]
fn only_the_empty_family_is_bare() {
    let only_v4 = addresses(&[Ipv4Addr::new(192, 0, 2, 77)], &[]);
    assert_eq!(
        observe(&only_v4, RecordType::A, false, None, false)
            .answers
            .len(),
        1
    );
    assert_bare(
        &observe(&only_v4, RecordType::AAAA, false, None, false),
        "AAAA with only IPv4",
    );

    let only_v6 = addresses(&[], &["2001:db8::77".parse().unwrap()]);
    assert_eq!(
        observe(&only_v6, RecordType::AAAA, false, None, false)
            .answers
            .len(),
        1
    );
    assert_bare(
        &observe(&only_v6, RecordType::A, false, None, false),
        "A with only IPv6",
    );
}

#[test]
fn recursion_available_follows_the_report_setting_on_a_bare_reply() {
    let mode = addresses(&[], &[]);
    let silent = observe(&mode, RecordType::A, false, None, true);
    assert!(silent.metadata.recursion_available);
    let reporting = observe(&mode, RecordType::A, false, Some("source=test"), true);
    assert!(!reporting.metadata.recursion_available);
    assert_bare(&reporting, "A with a report and no EDNS");
}

#[test]
fn a_report_on_an_empty_a_reply_adds_no_records() {
    let mode = addresses(&[], &[]);
    let reply = observe(&mode, RecordType::A, true, Some("source=test"), false);
    assert_bare(&reply, "A with a report and EDNS");
    let edns = reply.edns.as_ref().unwrap();
    assert!(edns.options().get(EdnsCode::Unknown(15)).is_some());
}
