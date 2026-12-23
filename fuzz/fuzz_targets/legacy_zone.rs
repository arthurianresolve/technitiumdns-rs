#![no_main]

use std::num::NonZeroU32;

use libfuzzer_sys::fuzz_target;
use tdns_legacy::zone::read_early_zone;

fuzz_target!(|bytes: &[u8]| {
    let budget = NonZeroU32::new(256).unwrap();
    let Ok(zone) = read_early_zone(bytes, budget) else {
        return;
    };
    assert!(matches!(bytes[2], 2 | 3));
    let offset = if bytes[2] == 2 { 3 } else { 4 };
    let declared = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
    assert_eq!(zone.records.len(), declared as usize);
    assert!(declared <= budget.get());
    assert_eq!(
        zone.records
            .iter()
            .rposition(|record| record.data.soa_serial().is_some()),
        Some(zone.soa_index)
    );
    if bytes[2] == 2 {
        assert!(!zone.disabled && !zone.records.iter().any(|r| r.disabled));
    } else {
        assert_eq!(zone.disabled, bytes[3] != 0);
    }
    if let Some(smaller) = NonZeroU32::new(declared - 1) {
        assert!(read_early_zone(bytes, smaller).is_err());
    }
    assert!(read_early_zone(&bytes[..bytes.len() - 1], budget).is_err());
});
