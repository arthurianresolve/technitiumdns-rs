use std::net::Ipv4Addr;

use hickory_proto::op::Message;
use serde_json::{Value, json};
use tdns_wire::datagram::{BlockingMode, BlockingSoa, Datagram};

const CORE_INPUTS: &str = include_str!("../../../evidence/s04/core-report-mode-inputs.json");
const CORE_REFERENCE: &str = include_str!("../../../evidence/s04/core-report-mode-reference.json");
const ADVANCED_INPUTS: &str =
    include_str!("../../../evidence/s04/advanced-report-mode-inputs.json");
const ADVANCED_REFERENCE: &str =
    include_str!("../../../evidence/s04/advanced-report-mode-reference.json");

#[test]
fn core_wire_reporting_matches_pinned_responses() {
    replay(CORE_INPUTS, CORE_REFERENCE, None);
}

#[test]
fn advanced_wire_reporting_matches_pinned_responses() {
    replay(ADVANCED_INPUTS, ADVANCED_REFERENCE, None);
}

#[test]
#[ignore = "single-invocation probe for the optional report decision collector"]
fn observe_blocking_report() {
    let id: u64 = std::env::var("TDNS_REPORT_DECISION_CASE")
        .unwrap()
        .parse()
        .unwrap();
    if id >= 700 {
        replay(CORE_INPUTS, CORE_REFERENCE, Some(id));
    } else {
        replay(ADVANCED_INPUTS, ADVANCED_REFERENCE, Some(id));
    }
}

fn hex(value: &Value) -> Vec<u8> {
    let value = value.as_str().unwrap();
    assert_eq!(value.len() % 2, 0);
    (0..value.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&value[index..index + 2], 16).unwrap())
        .collect()
}

fn replay(inputs: &str, reference: &str, only: Option<u64>) {
    let inputs: Value = serde_json::from_str(inputs).unwrap();
    let reference: Value = serde_json::from_str(reference).unwrap();
    let core = inputs.get("sources");
    let queries = inputs["queries"].as_array().unwrap();
    let rows = reference[if core.is_some() { "reports" } else { "packets" }]
        .as_array()
        .unwrap();
    assert_eq!(queries.len(), rows.len());
    let mut executed = 0;
    for (query, row) in queries.iter().zip(rows) {
        let packet = row.get("packet").unwrap_or(row);
        let id = query["id"].as_u64().unwrap();
        assert_eq!(packet["id"], id);
        if only.is_some_and(|value| value != id) {
            continue;
        }
        let name = query["name"].as_str().unwrap();
        let reporting = query["reporting"].as_bool().unwrap();
        let request_wire = hex(&packet["query_hex"]);
        let request = Datagram::decode(&request_wire).unwrap();
        let (answer, report_count) = match core {
            Some(sources) => {
                let matched = name.split_once('.').unwrap().1;
                let reports = reporting.then(|| {
                    sources
                        .as_object()
                        .unwrap()
                        .keys()
                        .map(|url| {
                            format!("source=block-list-zone; blockListUrl={url}; domain={matched}")
                        })
                        .collect::<Vec<_>>()
                });
                let parent_labels = matched.split('.').count() - 1;
                let answer = BlockingSoa::new(inputs["server_domain"].as_str().unwrap(), 30)
                    .unwrap()
                    .reply(&request, parent_labels, true, 1232, reports.as_deref());
                (answer, reports.as_ref().map_or(0, Vec::len))
            }
            None => {
                let config = &inputs["config"];
                let group = &config["advanced"]["groups"][0];
                let feed = &config["feeds"][0];
                let group_name = group["name"].as_str().unwrap();
                let url = feed["url"].as_str().unwrap();
                let report = reporting.then(|| format!("source=advanced-blocking-app; group={group_name}; blockListUrl={url}; domain={name}"));
                let ipv4 = group["response"]["ipv4"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|address| address.as_str().unwrap().parse::<Ipv4Addr>().unwrap())
                    .collect();
                let mode = BlockingMode::Addresses {
                    ipv4,
                    ipv6: Vec::new(),
                };
                let report_count = usize::from(report.is_some());
                let answer = BlockingSoa::new(config["server_name"].as_str().unwrap(), 30)
                    .unwrap()
                    .advanced_reply(&request, name.split('.').count(), &mode, true, 1232, report);
                (answer, report_count)
            }
        };
        let wire = answer.unwrap().encode_public().unwrap();
        let expected = packet.get("udp_hex").unwrap_or(&packet["response_hex"]);
        assert_eq!(
            Message::from_vec(&wire).unwrap(),
            Message::from_vec(&hex(expected)).unwrap(),
            "report case {id}"
        );
        if only.is_some() {
            println!(
                "report-decision {}",
                json!({"id":id,"query":request_wire,"report_count":report_count,"response":wire})
            );
        }
        executed += 1;
    }
    assert_eq!(executed, if only.is_some() { 1 } else { queries.len() });
}
