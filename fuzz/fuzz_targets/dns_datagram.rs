#![no_main]

use std::hint::black_box;

use libfuzzer_sys::fuzz_target;
use tdns_wire::datagram::Datagram;

fuzz_target!(|bytes: &[u8]| {
    if let Ok(packet) = Datagram::decode(bytes) {
        black_box(packet.opaque_records().count());
        black_box(packet.private_records().count());
        let _ = black_box(packet.encode_internal());
    }
});
