use tdns_testkit::{
    CallObservation, ReplayError, TtlBaseline, ZeroCallVerdict, compare_zero_calls,
    reviewed_ttl_baseline,
};

const EXPECTED: &str = include_str!("../../../evidence/s00/review-2026-12-15/ttl-expected.jsonl");

#[test]
fn s00_baseline_and_four_controls() {
    let baseline = reviewed_ttl_baseline().unwrap();
    assert_eq!(baseline.compare(EXPECTED.as_bytes()), Ok(24));

    let changed = EXPECTED.replacen("\"seconds\":0", "\"seconds\":1", 1);
    assert_eq!(
        baseline.compare(changed.as_bytes()),
        Err(ReplayError::Difference {
            id: "S02-TTL-001".into(),
            field: "seconds"
        })
    );

    let first = EXPECTED.lines().next().unwrap();
    let missing = EXPECTED.strip_prefix(&format!("{first}\n")).unwrap();
    assert_eq!(
        baseline.compare(missing.as_bytes()),
        Err(ReplayError::Missing("S02-TTL-001".into()))
    );

    let duplicate = format!("{EXPECTED}{first}\n");
    assert_eq!(
        baseline.compare(duplicate.as_bytes()),
        Err(ReplayError::Duplicate("S02-TTL-001".into()))
    );

    let error_to_value =
        EXPECTED.replacen("\"error\":\"System.FormatException\"", "\"seconds\":0", 1);
    assert_eq!(
        baseline.compare(error_to_value.as_bytes()),
        Err(ReplayError::Difference {
            id: "S02-TTL-008".into(),
            field: "error"
        })
    );
}

#[test]
fn rejects_stale_baseline_and_invalid_outcomes() {
    let seeds = include_bytes!("../../../technitiumdns-rs/Technitium-Rust-TTL-Inputs.jsonl");
    let result = TtlBaseline::load(
        seeds,
        b"altered",
        "9bb3bcd56de31ec203bbcbc5804c328196ed2aefc713014fc8f505ad96e0ff1c",
        "15947a45075f814465dc214849a0a0d871c56d3e911ea8091edb5c59882109e1",
    );
    assert!(matches!(result, Err(ReplayError::Digest("expected"))));

    let baseline = reviewed_ttl_baseline().unwrap();
    for invalid in [
        "true",
        "-1",
        "4294967296",
        "0,\"seconds\":0",
        "0,\"text\":\"also\"",
    ] {
        let changed = EXPECTED.replacen("\"seconds\":0", &format!("\"seconds\":{invalid}"), 1);
        assert!(
            matches!(
                baseline.compare(changed.as_bytes()),
                Err(ReplayError::Json { line: 1, .. })
            ),
            "{invalid}"
        );
    }
    let unknown_category = EXPECTED.replacen("System.FormatException", "harness timed out", 1);
    assert!(matches!(
        baseline.compare(unknown_category.as_bytes()),
        Err(ReplayError::Json { line: 8, .. })
    ));
}

#[test]
fn q008_synthetic_observer_windows() {
    // All three cases assume the same matching REFUSED reply.
    let complete = serde_json::from_str(r#"{"window":"complete","calls":0}"#).unwrap();
    let interrupted = serde_json::from_str(r#"{"window":"interrupted","calls":0}"#).unwrap();
    assert_eq!(
        compare_zero_calls(Some(complete)),
        ZeroCallVerdict::Match,
        "S01-EVIDENCE-001"
    );
    assert_eq!(
        compare_zero_calls(Some(interrupted)),
        ZeroCallVerdict::Incomplete,
        "S01-EVIDENCE-002"
    );
    assert_eq!(
        compare_zero_calls(None),
        ZeroCallVerdict::Missing,
        "S01-EVIDENCE-003"
    );
    assert_eq!(
        compare_zero_calls(Some(CallObservation::Interrupted { calls: 1 })),
        ZeroCallVerdict::CallsObserved(1)
    );
    assert!(serde_json::from_str::<CallObservation>(r#"{"window":"complete"}"#).is_err());
}
