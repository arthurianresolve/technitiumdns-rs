//! Synthetic DNS wire inputs shared between codec and real-socket tests.

pub struct SoaFixture {
    pub query: Vec<u8>,
    pub response: Vec<u8>,
    pub rdlength: usize,
}

fn put_name(p: &mut Vec<u8>, name: &str) {
    for label in name.split('.') {
        p.push(u8::try_from(label.len()).unwrap());
        p.extend_from_slice(label.as_bytes());
    }
    p.push(0);
}

pub fn put_u16(p: &mut Vec<u8>, value: u16) {
    p.extend_from_slice(&value.to_be_bytes());
}

pub fn put_rr(p: &mut Vec<u8>, owner: &str, code: u16, data: &[u8]) -> usize {
    put_name(p, owner);
    put_u16(p, code);
    put_u16(p, 1);
    p.extend_from_slice(&300u32.to_be_bytes());
    let length_offset = p.len();
    put_u16(p, u16::try_from(data.len()).unwrap());
    p.extend_from_slice(data);
    length_offset
}

/// Build an RFC 1035 SOA followed by a distinct A RR, independent of production encoding.
pub fn fixture_soa(leading_label: &str, compressed: bool) -> SoaFixture {
    let mut packet = vec![0x21, 0x09, 0x84, 0, 0, 1, 0, 2, 0, 0, 0, 0];
    let example_offset = packet.len() + 1 + leading_label.len();
    put_name(&mut packet, &format!("{leading_label}.example"));
    put_u16(&mut packet, 6);
    put_u16(&mut packet, 1);
    let question_end = packet.len();
    let mut soa = Vec::new();
    if compressed {
        for label in ["ns", "hostmaster"] {
            soa.push(u8::try_from(label.len()).unwrap());
            soa.extend_from_slice(label.as_bytes());
            put_u16(&mut soa, 0xc000 | u16::try_from(example_offset).unwrap());
        }
    } else {
        put_name(&mut soa, "ns.example");
        put_name(&mut soa, "hostmaster.example");
    }
    for value in [127u32, 3600, 600, 86_400, 900] {
        soa.extend_from_slice(&value.to_be_bytes());
    }
    let rdlength = put_rr(&mut packet, "example", 6, &soa);
    put_rr(&mut packet, "marker.example", 1, &[192, 0, 2, 19]);
    let mut query = packet[..question_end].to_vec();
    query[2] = 0;
    query[6..8].fill(0);
    SoaFixture {
        query,
        response: packet,
        rdlength,
    }
}
