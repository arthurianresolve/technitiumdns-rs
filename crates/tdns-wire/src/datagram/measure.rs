//! S02-DECODE-001/002. Observe the actual decoding path on this test thread.
//! The pointer bound is a conservative charge, not a count of Hickory jumps.
//! Consumed bytes are forward cursor movement, excluding nested name reads.

use std::cell::RefCell;

use serde_json::json;

use super::*;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Work {
    pub(super) scanned_pairs: usize,
    pub(super) pointer_bound: usize,
    pub(super) passes: usize,
    pub(super) consumed: usize,
    pub(super) records_checked: usize,
    pub(super) empty_conversions: usize,
}

thread_local! {
    static TRACE: RefCell<Option<Work>> = const { RefCell::new(None) };
}

pub(super) fn note(update: impl FnOnce(&mut Work)) {
    TRACE.with_borrow_mut(|trace| {
        if let Some(work) = trace {
            update(work);
        }
    });
}

fn observe(bytes: &[u8], limit: usize) -> (Result<Datagram, WireError>, Work) {
    TRACE.set(Some(Work::default()));
    let result = Datagram::decode_with_budget(bytes, limit);
    (result, TRACE.take().unwrap())
}

fn frame(first: &[u8], second: &[u8], data: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0, 1, 0x84, 0, 0, 1, 0, 2, 0, 0, 0, 0];
    bytes.extend_from_slice(b"\x01a\0\0\x01\0\x01");
    bytes.extend_from_slice(first);
    bytes.extend_from_slice(b"\xfd\xe8\0\x01\0\0\0\x01\0");
    bytes.push(u8::try_from(data.len()).unwrap());
    bytes.extend_from_slice(data);
    bytes.extend_from_slice(second);
    bytes.extend_from_slice(b"\0\x01\0\x01\0\0\0\x01\0\x04\x7f\0\0\x01");
    bytes
}

fn verify_records(message: &Datagram, data: &[u8]) {
    assert_eq!(message.0.queries.len(), 1);
    assert_eq!(message.0.answers.len(), 2);
    assert!(matches!(
        &message.0.answers[0].data,
        RData::Unknown { code: RecordType::Unknown(65_000), rdata }
            if rdata.anything.as_slice() == data
    ));
    for answer in &message.0.answers {
        assert_eq!(answer.name.to_ascii(), "a.");
        assert_eq!(answer.ttl, 1);
    }
    assert!(matches!(message.0.answers[1].data, RData::A(a) if a.0.octets() == [127, 0, 0, 1]));
}

#[test]
fn q036_decode_budget_counts_whole_frame_including_empty_records() {
    // One question and two records reserve seven name slots. Direct owners
    // both reference byte 12. The chained owner references the first at 19.
    // These fixed expectations are independent of the span-selection code.
    const PLAIN: &[u8] = b"\x01a\0";
    const DIRECT: &[u8] = b"\xc0\x0c";
    const CHAIN: &[u8] = b"\xc0\x13";
    for data in [b"".as_slice(), b"x"] {
        let empty = data.is_empty();
        let reference = frame(DIRECT, DIRECT, data);
        for (layout, first, second, bound, cutoff) in [
            ("plain", PLAIN, PLAIN, 0, 0),
            ("direct", DIRECT, DIRECT, 7, 20),
            ("chain", DIRECT, CHAIN, 14, 32 + data.len()),
        ] {
            let bytes = frame(first, second, data);
            // The production budget covers these frames without scanning.
            let (normal, fast) = observe(&bytes, MAX_POINTER_WORK);
            verify_records(&normal.unwrap(), data);
            let complete = Work {
                scanned_pairs: bytes.len() - 1,
                pointer_bound: bound,
                passes: 1,
                consumed: bytes.len(),
                records_checked: 2,
                empty_conversions: usize::from(empty),
            };
            assert_eq!(
                fast,
                Work {
                    scanned_pairs: 0,
                    pointer_bound: 7 * bytes.len(),
                    ..complete
                }
            );

            for case in ["valid", "trailing", "truncated", "over-budget"] {
                let mut sample = bytes.clone();
                let mut limit = bound;
                let mut expected = complete;
                let error = match case {
                    "valid" => None,
                    "trailing" => {
                        sample.push(0);
                        expected.scanned_pairs += 1;
                        Some(WireError::TrailingBytes)
                    }
                    "truncated" => {
                        sample.pop();
                        expected.scanned_pairs -= 1;
                        // The incomplete four-byte marker leaves the cursor
                        // at the start of RDATA before normalization begins.
                        expected.consumed -= 4;
                        expected.records_checked = 0;
                        expected.empty_conversions = 0;
                        Some(WireError::InvalidMessage)
                    }
                    "over-budget" if bound == 0 => continue,
                    "over-budget" => {
                        limit -= 1;
                        expected = Work {
                            scanned_pairs: cutoff,
                            pointer_bound: bound,
                            consumed: 12,
                            ..Work::default()
                        };
                        Some(WireError::InvalidMessage)
                    }
                    _ => unreachable!(),
                };
                let (result, work) = observe(&sample, limit);
                assert_eq!(result.as_ref().err().copied(), error);
                assert_eq!(work, expected, "{layout} {empty} {case}");
                let verdict = match result {
                    Ok(message) => {
                        verify_records(&message, data);
                        assert_eq!(message.encode_public().unwrap(), reference);
                        "accepted"
                    }
                    Err(WireError::TrailingBytes) => "trailing",
                    Err(WireError::InvalidMessage) => "invalid",
                    Err(other) => panic!("unexpected error {other}"),
                };
                if error.is_some() {
                    let recovered = Datagram::decode_with_budget(&bytes, bound).unwrap();
                    verify_records(&recovered, data);
                }
                let row = json!({
                    "layout": layout, "empty": empty, "case": case,
                    "payload_bytes": sample.len(), "limit": limit,
                    "scanned_pairs": work.scanned_pairs, "pointer_bound": work.pointer_bound,
                    "passes": work.passes, "consumed": work.consumed,
                    "records_checked": work.records_checked,
                    "empty_conversions": work.empty_conversions, "verdict": verdict,
                });
                println!("\nS02-DECODE-OBS {row}");
            }
        }
    }
}

#[test]
fn q036_excludes_incomplete_work_even_when_verdict_matches() {
    let mut bytes = frame(b"\xc0\x0c", b"\xc0\x0c", &[]);
    bytes.push(0);
    let (result, actual) = observe(&bytes, 7);
    let expected = (
        WireError::TrailingBytes,
        Work {
            scanned_pairs: 47,
            pointer_bound: 7,
            passes: 1,
            consumed: 47,
            records_checked: 2,
            empty_conversions: 1,
        },
    );
    let verdict = result.unwrap_err();
    assert_eq!((verdict, actual), expected);
    // Keep the rejection but remove the empty conversion, the section pass
    // or the three reserved name slots of the empty record.
    for incomplete in [
        Work {
            empty_conversions: 0,
            ..actual
        },
        Work {
            passes: 0,
            ..actual
        },
        Work {
            pointer_bound: 4,
            ..actual
        },
    ] {
        assert_ne!((verdict, incomplete), expected);
    }
}

#[test]
fn q036_expanded_names_and_incomplete_second_owner() {
    // A one-byte prefix plus this 253-byte suffix expands to exactly 255.
    let mut suffix = Vec::new();
    for len in [63, 63, 63, 59] {
        suffix.push(len);
        suffix.extend(std::iter::repeat_n(b'a', usize::from(len)));
    }
    suffix.push(0);
    assert_eq!(suffix.len(), 253);
    for data in [b"".as_slice(), b"x"] {
        let with_suffix = |first: &[u8], second: &[u8]| {
            let mut packet = frame(first, second, data);
            packet.splice(12..15, suffix.iter().copied());
            packet
        };
        let expanded = [b"\x01a".as_slice(), &suffix].concat();
        let plain = with_suffix(&expanded, &suffix);
        let compressed = with_suffix(b"\x01a\xc0\x0c", b"\xc0\x0c");
        assert_eq!(
            Datagram::decode(&plain).unwrap().encode_public().unwrap(),
            compressed
        );
        let too_long = with_suffix(b"\x02aa\xc0\x0c", b"\xc0\x0c");
        let second = 12 + 253 + 4 + 4 + 10 + data.len();
        let truncated = &compressed[..second + 1];
        for (invalid, consumed) in [(&too_long[..], 12 + 253 + 4 + 5), (truncated, second)] {
            let (result, work) = observe(invalid, 7);
            assert_eq!(result.unwrap_err(), WireError::InvalidMessage);
            assert_eq!(
                work,
                Work {
                    scanned_pairs: invalid.len() - 1,
                    pointer_bound: 7,
                    passes: 1,
                    consumed,
                    ..Work::default()
                }
            );
            let (result, work) = observe(&compressed, 7);
            assert_eq!(work.consumed, compressed.len());
            assert_eq!(work.records_checked, 2);
            assert_eq!(work.empty_conversions, usize::from(data.is_empty()));
            assert_eq!(result.unwrap().encode_public().unwrap(), compressed);
        }
    }
}

#[test]
fn q036_payload_and_section_capacity_boundaries() {
    // Limit only the four section vectors' retained inline storage. This
    // excludes nested allocations, temporary storage and allocator overhead.
    const SECTION_CAPACITY_LIMIT: usize = 8 * 1024 * 1024;
    assert_eq!(MAX_DNS_PAYLOAD, 65_535);
    assert_eq!(MAX_POINTER_WORK, 4_194_304);
    // Fill each shape to exactly 65535 octets with minimal entries and a
    // single longer label. The question-only case measures wire framing,
    // without asserting that a dispatcher should accept multiple questions.
    for (shape, questions, answers, extra, data) in [
        ("questions", 13_104u16, 0u16, 3u8, b"".as_slice()),
        ("empty", 1, 5_956, 2, b""),
        ("ordinary", 1, 5_459, 10, b"x"),
    ] {
        let mut bytes = vec![0, 1, 0x84, 0];
        bytes.extend_from_slice(&questions.to_be_bytes());
        bytes.extend_from_slice(&answers.to_be_bytes());
        bytes.extend_from_slice(&[0; 4]);
        bytes.push(extra - 1);
        bytes.extend(std::iter::repeat_n(b'a', usize::from(extra - 1)));
        for _ in 0..questions {
            bytes.extend_from_slice(b"\0\0\x01\0\x01");
        }
        for _ in 0..answers {
            bytes.extend_from_slice(b"\0\xfd\xe8\0\x01\0\0\0\x01\0");
            bytes.push(u8::try_from(data.len()).unwrap());
            bytes.extend_from_slice(data);
        }
        assert_eq!(bytes.len(), MAX_DNS_PAYLOAD);
        bytes.push(0);
        let (rejected, work) = observe(&bytes, MAX_POINTER_WORK);
        assert_eq!(rejected.unwrap_err(), WireError::Oversized);
        assert_eq!(work, Work::default());
        bytes.pop();

        let (accepted, work) = observe(&bytes, MAX_POINTER_WORK);
        let message = accepted.unwrap().0;
        assert_eq!(work.passes, 1);
        assert_eq!(work.consumed, MAX_DNS_PAYLOAD);
        assert_eq!(work.scanned_pairs, MAX_DNS_PAYLOAD - 1);
        assert!(work.pointer_bound <= MAX_POINTER_WORK);
        assert_eq!(work.records_checked, usize::from(answers));
        assert_eq!(
            work.empty_conversions,
            if data.is_empty() {
                usize::from(answers)
            } else {
                0
            }
        );
        assert_eq!(message.queries.len(), usize::from(questions));
        assert_eq!(message.answers.len(), usize::from(answers));
        let query_slots = message.queries.capacity();
        let record_slots = message.answers.capacity()
            + message.authorities.capacity()
            + message.additionals.capacity();
        let section_bytes = query_slots * size_of::<Query>() + record_slots * size_of::<Record>();
        assert!(section_bytes <= SECTION_CAPACITY_LIMIT);
        let row = json!({
            "shape": shape, "queries": questions, "answers": answers,
            "query_slots": query_slots, "record_slots": record_slots,
            "section_bytes": section_bytes, "ceiling": SECTION_CAPACITY_LIMIT,
        });
        println!("\nS02-DECODE-CAP {row}");
    }
}
