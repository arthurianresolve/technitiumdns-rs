use std::net::Ipv4Addr;

use tdns_testkit::dns_fixtures::{SoaFixture, fixture_soa, put_rr};
use tdns_wire::datagram::WireError;
use tdns_wire::standalone::StandaloneRecord;

#[test]
fn reads_one_record_and_preserves_the_next() {
    let mut stream = Vec::new();
    put_rr(&mut stream, "host.example", 1, &[192, 0, 2, 7]);
    let boundary = stream.len();
    put_rr(&mut stream, "next.example", 1, &[192, 0, 2, 8]);

    let (first, rest) = StandaloneRecord::read_prefix(&stream).unwrap();
    assert_eq!(first.owner().to_ascii(), "host.example.");
    assert_eq!((first.code(), first.class(), first.ttl()), (1, 1, 300));
    assert_eq!(first.ipv4_address(), Some(Ipv4Addr::new(192, 0, 2, 7)));
    assert_eq!(rest, &stream[boundary..]);
    let (next, rest) = StandaloneRecord::read_prefix(rest).unwrap();
    assert_eq!(next.ipv4_address(), Some(Ipv4Addr::new(192, 0, 2, 8)));
    assert!(rest.is_empty());

    for end in 0..boundary {
        assert_eq!(
            StandaloneRecord::read_prefix(&stream[..end]).unwrap_err(),
            WireError::InvalidMessage,
            "accepted incomplete A record at byte {end}",
        );
    }
}

#[test]
fn q021_standalone_soa_reports_its_serial() {
    let SoaFixture {
        response, rdlength, ..
    } = fixture_soa("probe", false);
    let data_start = rdlength + 2;
    let size = u16::from_be_bytes(response[rdlength..data_start].try_into().unwrap());
    let mut encoded = Vec::new();
    put_rr(
        &mut encoded,
        "example",
        6,
        &response[data_start..data_start + usize::from(size)],
    );

    let (record, rest) = StandaloneRecord::read_prefix(&encoded).unwrap();
    assert_eq!(record.soa_serial(), Some(127));
    assert_eq!(record.ipv4_address(), None);
    assert!(rest.is_empty());
}

#[test]
fn empty_unknown_rdata_preserves_the_record_boundary() {
    let mut encoded = Vec::new();
    put_rr(&mut encoded, "example", 65_003, &[]);
    let boundary = encoded.len();
    put_rr(&mut encoded, "marker.example", 1, &[192, 0, 2, 19]);

    let (record, rest) = StandaloneRecord::read_prefix(&encoded).unwrap();
    assert_eq!(record.code(), 65_003);
    assert!(record.private_rdata().is_none());
    assert_eq!(rest, &encoded[boundary..]);
}
