//! Q036 paired valid packets. The Rust test runs without a reference runtime.
use std::fmt::Write;

use hickory_proto::op::{Header, MessageType, Query};
use hickory_proto::rr::{DNSClass, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinDecoder};
use serde_json::{Value, json};
use tdns_testkit::dns_fixtures::put_u16;
use tdns_wire::datagram::{Datagram, ResponseCode};

fn append_rr(wire: &mut Vec<u8>, owner: &[u8], code: u16, ttl: u32, data: &[u8]) -> usize {
    let offset = wire.len();
    wire.extend_from_slice(owner);
    put_u16(wire, code);
    put_u16(wire, 1);
    wire.extend(ttl.to_be_bytes());
    put_u16(wire, u16::try_from(data.len()).unwrap());
    wire.extend_from_slice(data);
    offset
}

fn fixture(id: u16, boundary: bool, data: &[u8], compressed: bool) -> (Vec<u8>, [usize; 3]) {
    let mut wire = id.to_be_bytes().to_vec();
    wire.extend([0x84, 0, 0, 1, 0, 1, 0, 0, 0, 2]);
    let zone = b"\x03lab\x07example\x03com\0";
    wire.extend(zone);
    wire.extend([0, 2, 0, 1]);

    let owner: &[u8] = if compressed { &[0xc0, 12] } else { zone };
    let mut target = Vec::new();
    if boundary {
        // 238 octets before the 17-octet suffix, including the root.
        for (byte, len) in [(b'a', 63), (b'b', 63), (b'c', 63), (b'd', 45)] {
            target.push(len);
            target.extend(std::iter::repeat_n(byte, usize::from(len)));
        }
    } else {
        target.extend(b"\x02ns");
    }
    target.extend_from_slice(owner);
    let ns = append_rr(&mut wire, owner, 2, 300, &target);
    let start = u16::try_from(wire.len() - target.len()).unwrap();
    let pointer = (0xc000 | start).to_be_bytes();
    let server: &[u8] = if compressed { &pointer } else { &target };
    let opaque = append_rr(&mut wire, server, 65_003, 60, data);
    let address = append_rr(&mut wire, server, 1, 90, &[192, 0, 2, 17]);
    (wire, [ns, opaque, address])
}

fn hex(bytes: &[u8]) -> String {
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(result, "{byte:02x}").unwrap();
    }
    result
}

// Datagram deliberately does not retain source offsets. Inspect the input
// separately and compare its record values with the production re-encoding.
fn inspect(wire: &[u8], id: u16) -> ([usize; 3], [Value; 3], usize) {
    let mut decoder = BinDecoder::new(wire);
    let Header { metadata, counts } = Header::read(&mut decoder).unwrap();
    assert_eq!(metadata.id, id);
    assert_eq!(metadata.message_type, MessageType::Response);
    assert!(metadata.authoritative && !metadata.truncation);
    assert_eq!(metadata.response_code, ResponseCode::NoError);
    assert_eq!(
        (
            counts.queries,
            counts.answers,
            counts.authorities,
            counts.additionals
        ),
        (1, 1, 0, 2)
    );
    let question = Query::read(&mut decoder).unwrap();
    assert_eq!(question.name.to_ascii(), "lab.example.com.");
    assert_eq!(question.query_type, RecordType::NS);
    assert_eq!(question.query_class, DNSClass::IN);
    let mut offsets = [0; 3];
    let records = std::array::from_fn(|i| {
        offsets[i] = decoder.index();
        let rr = Record::read(&mut decoder).unwrap();
        let data = match &rr.data {
            RData::NS(ns) => ns.0.to_ascii(),
            RData::A(address) => address.to_string(),
            RData::Unknown { rdata, .. } => hex(&rdata.anything),
            RData::Update0(RecordType::Unknown(65_003)) => String::new(),
            _ => panic!("unexpected fixture record"),
        };
        json!({"owner": rr.name.to_ascii(), "type": u16::from(rr.record_type()),
               "class": u16::from(rr.dns_class), "ttl": rr.ttl, "data": data})
    });
    assert!(decoder.is_empty());
    (offsets, records, decoder.index())
}

fn observe(id: u16, boundary: bool, empty: bool, compressed: bool) -> [Value; 3] {
    let data: &[u8] = if empty { &[] } else { &[1, 2, 3] };
    let (wire, expected_offsets) = fixture(id, boundary, data, compressed);
    let decoded = Datagram::decode(&wire).unwrap();
    assert_eq!(decoded.id(), id);
    assert!(decoded.is_standard_query() && !decoded.is_request());
    let (name, class, kind) = decoded.single_question().unwrap();
    assert_eq!((class, kind), (DNSClass::IN, RecordType::NS));
    assert_eq!(
        decoded.opaque_records().collect::<Vec<_>>(),
        [(65_003, data)]
    );
    let (offsets, input, consumed) = inspect(&wire, id);
    assert_eq!(offsets, expected_offsets);
    assert_eq!(consumed, wire.len());
    let (_, mut rrs, _) = inspect(&decoded.encode_public().unwrap(), id);
    assert_eq!(rrs, input);
    let target = rrs[0]["data"].as_str().unwrap();
    assert_eq!(target.len() + 1, if boundary { 255 } else { 20 });
    assert!(target.ends_with(".lab.example.com."));
    assert_eq!(rrs[1]["owner"], target);
    assert_eq!(rrs[1]["data"], hex(data));
    assert_eq!(rrs[2]["owner"], target);
    assert_eq!(rrs[2]["data"], "192.0.2.17");
    for (row, offset) in rrs.iter_mut().zip(offsets) {
        row["offset"] = json!(offset);
    }
    let observation = json!({
        "case_id": "S02-DECODE-001", "id": id, "boundary": boundary, "empty": empty,
        "compressed": compressed, "input_hex": hex(&wire), "consumed": consumed,
        "question": name.to_ascii(), "rrs": rrs,
    });
    println!("\nS02-DECODE-OBS {observation}");
    input
}

#[test]
fn q036_compression_preserves_boundary_names_and_following_records() {
    let mut id = 43_001;
    for boundary in [false, true] {
        for empty in [false, true] {
            let plain = observe(id, boundary, empty, false);
            let compressed = observe(id + 1, boundary, empty, true);
            assert_eq!(plain, compressed);
            id += 2;
        }
    }
}
