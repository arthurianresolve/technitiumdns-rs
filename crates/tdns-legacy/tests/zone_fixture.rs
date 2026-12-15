use std::{fs, net::Ipv4Addr, num::NonZeroU32, path::Path};

use tdns_legacy::ZoneEnvelopeError;
use tdns_legacy::zone::{ZoneImportError, read_early_zone};

const FIXTURE: &str = "../../evidence/s02/legacy-zone/zones.tsv";
const LIMIT: NonZeroU32 = NonZeroU32::new(8).unwrap();

fn decode_hex(hex: &str) -> Vec<u8> {
    let (pairs, remainder) = hex.as_bytes().as_chunks::<2>();
    assert!(remainder.is_empty());
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn legacy_zone_import_matches_pinned_record_values() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(FIXTURE);
    let source = fs::read_to_string(&path).unwrap();
    let mut cases = 0;
    for line in source.lines() {
        let [id, hex, owner, serial, address, ttl]: [&str; 6] =
            line.split('\t').collect::<Vec<_>>().try_into().unwrap();
        let blob = decode_hex(hex);
        let got = read_early_zone(&blob, LIMIT).unwrap();
        assert_eq!(got.records.len(), 2, "{id}");
        assert_eq!(got.soa_index, 0, "{id}");
        assert_eq!(got.disabled, id == "S02-DZ-03");
        let soa = &got.records[got.soa_index];
        assert!(!soa.disabled);
        assert_eq!(soa.data.owner().to_ascii(), format!("{owner}."));
        assert_eq!(soa.data.class(), 1);
        assert_eq!(soa.data.ttl(), 900);
        assert_eq!(soa.data.soa_serial(), Some(serial.parse().unwrap()));
        let a = &got.records[1];
        assert_eq!(a.disabled, id == "S02-DZ-03");
        assert_eq!(a.data.owner().to_ascii(), "www.fixture.example.");
        assert_eq!(
            a.data.ipv4_address(),
            Some(address.parse::<Ipv4Addr>().unwrap())
        );
        assert_eq!(a.data.ttl(), ttl.parse::<u32>().unwrap());
        cases += 1;
    }
    assert_eq!(cases, 2);
    assert_eq!(fs::read_to_string(path).unwrap(), source);
}

#[test]
fn malformed_or_unsupported_zone_never_returns_a_partial_import() {
    let last = include_str!("../../../evidence/s02/legacy-zone/zones.tsv")
        .lines()
        .last()
        .unwrap();
    let blob = decode_hex(last.split('\t').nth(1).unwrap());
    for end in 0..blob.len() {
        assert!(
            read_early_zone(&blob[..end], LIMIT).is_err(),
            "prefix {end}"
        );
    }
    assert_eq!(
        read_early_zone(&blob, NonZeroU32::MIN).unwrap_err(),
        ZoneImportError::Envelope(ZoneEnvelopeError::RecordBudget(2))
    );
    let mut unsupported = blob.clone();
    let metadata = unsupported.len() - 2;
    unsupported[metadata] = 9;
    assert_eq!(
        read_early_zone(&unsupported, LIMIT).unwrap_err(),
        ZoneImportError::UnsupportedRecordInfo {
            index: 1,
            version: 9
        }
    );
    assert_eq!(
        read_early_zone(b"DZ\x04\x0e", LIMIT).unwrap_err(),
        ZoneImportError::UnsupportedZoneBody(4)
    );
    let mut trailing = blob;
    trailing.push(0);
    assert_eq!(
        read_early_zone(&trailing, LIMIT).unwrap_err(),
        ZoneImportError::TrailingBytes
    );
}
