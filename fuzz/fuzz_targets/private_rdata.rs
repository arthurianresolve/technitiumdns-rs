#![no_main]

use libfuzzer_sys::fuzz_target;
use tdns_wire::{datagram::PrivateType, private_rdata::PrivateRdata};

fuzz_target!(|bytes: &[u8]| {
    let Some((&selector, data)) = bytes.split_first() else {
        return;
    };
    let kind = match selector % 3 {
        0 => PrivateType::Aname,
        1 => PrivateType::Forwarder,
        _ => PrivateType::Application,
    };
    if let Ok(value) = PrivateRdata::decode(kind, data) {
        assert_eq!(value.kind(), kind);
        let wire = value.encode().unwrap();
        let reread = PrivateRdata::decode(kind, &wire).unwrap();
        assert_eq!(value, reread);
        assert_eq!(wire, reread.encode().unwrap());
    }
});
