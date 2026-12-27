use tdns_testkit::{TtlBaseline, TtlError, TtlInput, TtlOutcome, reviewed_ttl_baseline};
use tdns_wire::ttl;

fn replay(baseline: TtlBaseline, count: usize) {
    let mut observed = Vec::new();
    for case in baseline.inputs() {
        let outcome = match case {
            TtlInput::Parse { id, input } => match ttl::parse(input) {
                Ok(seconds) => TtlOutcome::Seconds {
                    id: id.clone(),
                    seconds,
                },
                Err(ttl::InvalidTtl) => TtlOutcome::Error {
                    id: id.clone(),
                    error: TtlError::Format,
                },
            },
            TtlInput::Format { id, input } => TtlOutcome::Text {
                id: id.clone(),
                text: ttl::format(*input),
            },
        };
        serde_json::to_writer(&mut observed, &outcome).unwrap();
        observed.push(b'\n');
    }
    assert_eq!(baseline.compare(&observed), Ok(count));
}

#[test]
fn matches_reviewed_pilot() {
    replay(reviewed_ttl_baseline().unwrap(), 24);
}

#[test]
fn matches_held_out_boundaries() {
    replay(
        TtlBaseline::load(
            include_bytes!("../../../evidence/s02/ttl/boundary-inputs.jsonl"),
            include_bytes!("../../../evidence/s02/ttl/boundary-expected.jsonl"),
            "1592d10f54d942b1616fd767dd8716eef372449151e71fb0ec6b08eeb1d13dce",
            "bec6ed91c98773e01d533a4ef667e8cbd28a0d3fd64a1be4a709f417b254c5b6",
        )
        .unwrap(),
        26,
    );
}

#[test]
fn round_trips_unit_and_unsigned_boundaries() {
    for center in [0u32, 60, 3600, 86_400, 604_800, u32::MAX] {
        for value in center.saturating_sub(2)..=center.saturating_add(2) {
            assert_eq!(ttl::parse(&ttl::format(value)), Ok(value));
        }
    }
    // A fixed xorshift stream exercises multi-unit outputs without a test dependency.
    let mut value = 0x4ab3_278d_u32;
    for _ in 0..16_384 {
        value ^= value << 13;
        value ^= value >> 17;
        value ^= value << 5;
        assert_eq!(ttl::parse(&ttl::format(value)), Ok(value));
    }
}

#[test]
fn s01_resource_001_rounds_the_remaining_lifetime_with_even_midpoints() {
    use std::time::Duration;
    use tdns_wire::ttl::remaining_ttl;

    for (ttl, nanos, expected) in [
        (60, 499_999_999, 60),
        (60, 500_000_000, 60),
        (60, 500_000_001, 59),
        (59, 500_000_000, 58),
        (60, 1_500_000_000, 58),
        (1, 499_999_999, 1),
        (1, 500_000_000, 0),
        (1, 1_000_000_000, 0),
        (0, 0, 0),
        (u32::MAX, 1, u32::MAX),
        (u32::MAX, 500_000_000, u32::MAX - 1),
    ] {
        assert_eq!(remaining_ttl(ttl, Duration::from_nanos(nanos)), expected);
    }
    assert_eq!(remaining_ttl(u32::MAX, Duration::MAX), 0);
}
