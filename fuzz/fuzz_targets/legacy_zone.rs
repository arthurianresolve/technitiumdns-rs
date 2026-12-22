#![no_main]

use std::{hint::black_box, num::NonZeroU32};

use libfuzzer_sys::fuzz_target;
use tdns_legacy::{inspect_zone, zone::read_early_zone};

fuzz_target!(|bytes: &[u8]| {
    let budget = NonZeroU32::new(32).unwrap();
    black_box(inspect_zone(bytes, budget));
    if let Ok(zone) = read_early_zone(bytes, budget) {
        black_box(zone.disabled);
        black_box(zone.soa_index);
        black_box(zone.records.len());
    }
});
