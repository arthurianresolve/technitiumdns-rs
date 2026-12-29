//! Standards-derived ordinary-denial regressions from the RFC 8198 audit.
//! These do not implement or qualify aggressive synthesis.
use hickory_proto::{
    dnssec::{
        Nsec3HashAlgorithm,
        rdata::{NSEC, NSEC3},
    },
    rr::{Name, RecordType},
};

#[test]
fn s05_validation_002_dname_owner_is_not_a_parent_delegation() {
    let nsec = NSEC::new_cover_self(
        Name::from_ascii("next.example.").unwrap(),
        [RecordType::DNAME, RecordType::NSEC, RecordType::RRSIG],
    );
    let nsec3 = NSEC3::try_new(
        Nsec3HashAlgorithm::SHA1,
        false,
        0,
        vec![],
        vec![0; 20],
        [RecordType::DNAME, RecordType::RRSIG],
    )
    .unwrap();
    // RFC 6840 section 4.1 restricts descendants of DNAME, not an absent
    // ordinary type at the authoritative DNAME owner's own name.
    assert!(!nsec.is_ancestor_delegation());
    assert!(!nsec3.is_ancestor_delegation());
}

use futures_util::{Stream, stream};
use hickory_net::{
    DnsError, DnsHandle, NetError, dnssec::DnssecDnsHandle, runtime::TokioRuntimeProvider,
    xfer::FirstAnswer,
};
use hickory_proto::{
    dnssec::{
        DnssecSigner, Proof, SigningKey, TrustAnchors,
        crypto::Ed25519SigningKey,
        rdata::{DNSKEY, DNSSECRData, RRSIG},
    },
    op::{DnsRequest, DnsRequestOptions, DnsResponse, Message, OpCode, Query, ResponseCode},
    rr::{DNSClass, LowerName, RData, Record, RecordSet, rdata::SOA},
};
use std::{
    collections::HashMap,
    pin::Pin,
    sync::Arc,
    time::{Duration, SystemTime},
};

const SALT: [u8; 4] = [0xaa, 0xbb, 0xcc, 0xdd];
fn name(value: &str) -> Name {
    Name::from_ascii(value).unwrap()
}
fn digest(value: &str) -> Vec<u8> {
    Nsec3HashAlgorithm::SHA1
        .hash(&SALT, &name(value), 12)
        .unwrap()
        .as_ref()
        .to_vec()
}
fn hash_label(value: &str) -> String {
    NSEC3::try_new(
        Nsec3HashAlgorithm::SHA1,
        false,
        12,
        SALT.to_vec(),
        digest(value),
        [],
    )
    .unwrap()
    .next_hashed_owner_name_base32()
    .unwrap()
    .to_string()
}
fn nsec3(owner: &str, next: &str, opt_out: bool, types: &[RecordType]) -> Record {
    nsec3_in_zone(owner, next, opt_out, types, "example.")
}
fn nsec3_in_zone(
    owner: &str,
    next: &str,
    opt_out: bool,
    types: &[RecordType],
    zone: &str,
) -> Record {
    Record::from_rdata(
        name(&format!("{}.{}", hash_label(owner), zone)),
        60,
        RData::DNSSEC(DNSSECRData::NSEC3(
            NSEC3::try_new(
                Nsec3HashAlgorithm::SHA1,
                opt_out,
                12,
                SALT.to_vec(),
                digest(next),
                types.iter().copied(),
            )
            .unwrap(),
        )),
    )
}
fn nsec(owner: &str, next: &str, types: &[RecordType]) -> Record {
    Record::from_rdata(
        name(owner),
        60,
        RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
            name(next),
            types.iter().copied(),
        ))),
    )
}
fn signer(zone: &Name) -> DnssecSigner {
    let key = Ed25519SigningKey::from_pkcs8(&Ed25519SigningKey::generate_pkcs8().unwrap()).unwrap();
    let public = key.to_public_key().unwrap();
    DnssecSigner::new(
        DNSKEY::from_key(&public),
        Box::new(key),
        zone.clone(),
        Duration::from_secs(7200),
    )
}
fn sign(records: Vec<Record>, key: &DnssecSigner) -> Vec<Record> {
    let first = &records[0];
    let mut set = RecordSet::with_ttl(first.name.clone(), first.record_type(), 60);
    for r in &records {
        set.insert(r.clone(), 0);
    }
    let sig = RRSIG::from_rrset(
        &set,
        DNSClass::IN,
        (SystemTime::now() - Duration::from_secs(60)).into(),
        key,
    )
    .unwrap();
    let mut out = records.clone();
    out.push(Record::from_rdata(
        first.name.clone(),
        60,
        RData::DNSSEC(DNSSECRData::RRSIG(sig)),
    ));
    out
}
#[derive(Clone)]
struct Peer {
    messages: Arc<HashMap<(Name, RecordType), Message>>,
}
impl DnsHandle for Peer {
    type Runtime = TokioRuntimeProvider;
    type Response = Pin<Box<dyn Stream<Item = Result<DnsResponse, NetError>> + Send>>;
    fn send(&self, request: DnsRequest) -> Self::Response {
        let query = request.queries[0].clone();
        let response = self
            .messages
            .get(&(query.name().clone(), query.query_type()))
            .map(|stored| {
                let mut message = stored.clone();
                message.metadata.id = request.metadata.id;
                message.add_query(query);
                DnsResponse::from_message(message).map_err(NetError::from)
            })
            .unwrap_or_else(|| Err(NetError::from("unexpected synthetic denial query")));
        Box::pin(stream::once(std::future::ready(response)))
    }
}
fn configured(query: &Query, rcode: ResponseCode, proofs: Vec<Record>) -> DnssecDnsHandle<Peer> {
    configured_with_wildcard(query, rcode, proofs, None)
}
fn configured_with_wildcard(
    query: &Query,
    rcode: ResponseCode,
    proofs: Vec<Record>,
    wildcard: Option<Name>,
) -> DnssecDnsHandle<Peer> {
    configured_with_soa(query, rcode, proofs, wildcard, true)
}
fn configured_with_soa(
    query: &Query,
    rcode: ResponseCode,
    proofs: Vec<Record>,
    wildcard: Option<Name>,
    include_soa: bool,
) -> DnssecDnsHandle<Peer> {
    configured_with_soa_in_zone(
        query,
        rcode,
        proofs,
        wildcard,
        name("example."),
        include_soa,
    )
}
fn configured_with_soa_in_zone(
    query: &Query,
    rcode: ResponseCode,
    proofs: Vec<Record>,
    wildcard: Option<Name>,
    zone: Name,
    include_soa: bool,
) -> DnssecDnsHandle<Peer> {
    let key = signer(&zone);
    let mut anchors = TrustAnchors::empty();
    anchors.insert_with_name(&key.key().to_public_key().unwrap(), LowerName::from(&zone));
    let mut dnskeys = Message::response(0, OpCode::Query);
    dnskeys.add_answers(sign(
        vec![Record::from_rdata(
            zone.clone(),
            60,
            RData::DNSSEC(DNSSECRData::DNSKEY(key.to_dnskey())),
        )],
        &key,
    ));
    let mut denial = Message::response(0, OpCode::Query);
    denial.metadata.response_code = rcode;
    // A peer AD bit is not sufficient. Opt-out-dependent conclusions must clear it.
    denial.metadata.authentic_data = true;
    if include_soa {
        denial.add_authorities(sign(
            vec![Record::from_rdata(
                zone.clone(),
                60,
                RData::SOA(SOA::new(
                    zone.prepend_label("ns").unwrap(),
                    zone.prepend_label("hostmaster").unwrap(),
                    1,
                    60,
                    60,
                    60,
                    60,
                )),
            )],
            &key,
        ));
    }
    for proof in proofs {
        denial.add_authorities(sign(vec![proof], &key));
    }
    if let Some(owner) = wildcard {
        let mut expanded = sign(
            vec![Record::from_rdata(
                owner,
                60,
                RData::A(hickory_proto::rr::rdata::A([192, 0, 2, 1].into())),
            )],
            &key,
        );
        for record in &mut expanded {
            record.name = query.name().clone();
        }
        denial.add_answers(expanded);
    }
    DnssecDnsHandle::with_trust_anchor(
        Peer {
            messages: Arc::new(HashMap::from([
                ((zone, RecordType::DNSKEY), dnskeys),
                ((query.name().clone(), query.query_type()), denial),
            ])),
        },
        Arc::new(anchors),
    )
}
fn configured_with_foreign_nsec(
    query: &Query,
    foreign_zone: Name,
    proof: Record,
) -> DnssecDnsHandle<Peer> {
    let zone = name("corpus.example.");
    let zone_key = signer(&zone);
    let foreign_key = signer(&foreign_zone);
    let mut anchors = TrustAnchors::empty();
    anchors.insert_with_name(
        &zone_key.key().to_public_key().unwrap(),
        LowerName::from(&zone),
    );
    anchors.insert_with_name(
        &foreign_key.key().to_public_key().unwrap(),
        LowerName::from(&foreign_zone),
    );

    let dnskeys = |key: &DnssecSigner| {
        let mut message = Message::response(0, OpCode::Query);
        message.add_answers(sign(
            vec![Record::from_rdata(
                key.signer_name().clone(),
                60,
                RData::DNSSEC(DNSSECRData::DNSKEY(key.to_dnskey())),
            )],
            key,
        ));
        message
    };

    let mut denial = Message::response(0, OpCode::Query);
    denial.metadata.response_code = ResponseCode::NXDomain;
    denial.metadata.authentic_data = true;
    denial.add_authorities(sign(
        vec![Record::from_rdata(
            zone.clone(),
            60,
            RData::SOA(SOA::new(
                zone.prepend_label("ns").unwrap(),
                zone.prepend_label("hostmaster").unwrap(),
                1,
                60,
                60,
                60,
                60,
            )),
        )],
        &zone_key,
    ));
    denial.add_authorities(sign(vec![proof], &foreign_key));

    DnssecDnsHandle::with_trust_anchor(
        Peer {
            messages: Arc::new(HashMap::from([
                ((zone, RecordType::DNSKEY), dnskeys(&zone_key)),
                ((foreign_zone, RecordType::DNSKEY), dnskeys(&foreign_key)),
                ((query.name().clone(), query.query_type()), denial),
            ])),
        },
        Arc::new(anchors),
    )
}

fn configured_with_parent_and_child_nsec3(
    query: &Query,
    parent_zone: Name,
    child_zone: Name,
    parent_proofs: Vec<Record>,
    child_proofs: Vec<Record>,
) -> DnssecDnsHandle<Peer> {
    let parent_key = signer(&parent_zone);
    let child_key = signer(&child_zone);
    let mut anchors = TrustAnchors::empty();
    anchors.insert_with_name(
        &parent_key.key().to_public_key().unwrap(),
        LowerName::from(&parent_zone),
    );
    anchors.insert_with_name(
        &child_key.key().to_public_key().unwrap(),
        LowerName::from(&child_zone),
    );

    let dnskeys = |key: &DnssecSigner| {
        let mut message = Message::response(0, OpCode::Query);
        message.add_answers(sign(
            vec![Record::from_rdata(
                key.signer_name().clone(),
                60,
                RData::DNSSEC(DNSSECRData::DNSKEY(key.to_dnskey())),
            )],
            key,
        ));
        message
    };

    let mut denial = Message::response(0, OpCode::Query);
    denial.metadata.response_code = ResponseCode::NoError;
    denial.metadata.authentic_data = true;
    denial.add_authorities(sign(
        vec![Record::from_rdata(
            parent_zone.clone(),
            60,
            RData::SOA(SOA::new(
                parent_zone.prepend_label("ns").unwrap(),
                parent_zone.prepend_label("hostmaster").unwrap(),
                1,
                60,
                60,
                60,
                60,
            )),
        )],
        &parent_key,
    ));
    for proof in parent_proofs {
        denial.add_authorities(sign(vec![proof], &parent_key));
    }
    for proof in child_proofs {
        denial.add_authorities(sign(vec![proof], &child_key));
    }

    DnssecDnsHandle::with_trust_anchor(
        Peer {
            messages: Arc::new(HashMap::from([
                (
                    (parent_zone.clone(), RecordType::DNSKEY),
                    dnskeys(&parent_key),
                ),
                (
                    (child_zone.clone(), RecordType::DNSKEY),
                    dnskeys(&child_key),
                ),
                ((query.name().clone(), query.query_type()), denial),
            ])),
        },
        Arc::new(anchors),
    )
}

async fn denial(
    query: Query,
    rcode: ResponseCode,
    proofs: Vec<Record>,
) -> Result<DnsResponse, NetError> {
    configured(&query, rcode, proofs)
        .lookup(query, DnsRequestOptions::default())
        .first_answer()
        .await
}
async fn denial_in_zone(
    query: Query,
    rcode: ResponseCode,
    proofs: Vec<Record>,
    zone: Name,
) -> Result<DnsResponse, NetError> {
    configured_with_soa_in_zone(&query, rcode, proofs, None, zone, true)
        .lookup(query, DnsRequestOptions::default())
        .first_answer()
        .await
}
fn name_error(opt_out: bool) -> Vec<Record> {
    // RFC 5155 Appendix B.1 roles. Hashes are checked against the published vector.
    vec![
        nsec3(
            "example.",
            "ns1.example.",
            opt_out,
            &[RecordType::SOA, RecordType::NS, RecordType::DNSKEY],
        ),
        nsec3("x.w.example.", "ai.example.", false, &[RecordType::MX]),
        nsec3(
            "a.example.",
            "x.w.example.",
            false,
            &[RecordType::DS, RecordType::NS],
        ),
    ]
}
#[test]
fn s05_validation_002_nsec3_hashes_match_independent_rfc5155_examples() {
    assert_eq!(
        hash_label("example.").to_ascii_lowercase(),
        "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom"
    );
    assert_eq!(
        hash_label("ns1.example.").to_ascii_lowercase(),
        "2t7b4g4vsa5smi47k61mv5bv1a22bojr"
    );
    assert_eq!(
        hash_label("x.w.example.").to_ascii_lowercase(),
        "b4um86eghhds6nea196smvmlo4ors995"
    );
}
#[tokio::test]
async fn s05_validation_002_opt_out_changes_ad_without_inventing_a_bogus_verdict() {
    for opt_out in [false, true] {
        let reply = denial(
            Query::query(name("a.c.x.w.example."), RecordType::A),
            ResponseCode::NXDomain,
            name_error(opt_out),
        )
        .await
        .unwrap();
        assert_eq!(reply.metadata.authentic_data, !opt_out);
        assert!(
            reply
                .authorities
                .iter()
                .any(|r| r.record_type() == RecordType::NSEC3 && r.proof == Proof::Secure)
        );
        assert_eq!(reply.soa().unwrap().proof().is_secure(), !opt_out);
    }
}

#[tokio::test]
async fn s05_validation_002_nsec3_name_error_requires_each_proof_role() {
    let query = Query::query(name("a.c.x.w.example."), RecordType::A);
    let complete = name_error(false);
    assert!(
        denial(query.clone(), ResponseCode::NXDomain, complete.clone())
            .await
            .unwrap()
            .metadata
            .authentic_data
    );

    for missing in 0..complete.len() {
        let incomplete = complete
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != missing)
            .map(|(_, record)| record.clone())
            .collect();
        assert!(
            denial(query.clone(), ResponseCode::NXDomain, incomplete)
                .await
                .is_err(),
            "NSEC3 name-error proof set missing role record {missing} must be rejected"
        );
    }
}

#[tokio::test]
async fn s05_validation_002_published_nsec3_exact_nodata_is_secure() {
    let reply = denial(
        Query::query(name("ns1.example."), RecordType::MX),
        ResponseCode::NoError,
        vec![nsec3(
            "ns1.example.",
            "x.y.w.example.",
            false,
            &[RecordType::A],
        )],
    )
    .await
    .unwrap();
    assert!(reply.metadata.authentic_data);
    assert!(reply.soa().unwrap().proof().is_secure());
}

#[tokio::test]
async fn s05_validation_002_ds_coverage_requires_a_complete_parent_proof() {
    // Complete CE and next-closer roles are required even when an interval
    // also directly covers the queried DS owner (RFC 5155 sections 8.6/8.9).
    let closest = nsec3(
        "example.",
        "ns1.example.",
        false,
        &[RecordType::SOA, RecordType::NS],
    );
    let covering = nsec3("ns1.example.", "x.w.example.", true, &[RecordType::A]);
    let query = Query::query(name("a.example."), RecordType::DS);
    assert!(
        denial(query.clone(), ResponseCode::NoError, vec![covering.clone()])
            .await
            .is_err()
    );
    let complete = denial(query, ResponseCode::NoError, vec![closest, covering])
        .await
        .unwrap();
    assert!(!complete.metadata.authentic_data);
}

#[tokio::test]
async fn s05_validation_002_ds_proof_rejects_child_apex_and_mixed_zones() {
    let query = Query::query(name("c.example."), RecordType::DS);
    let parent_zone = name("example.");
    let child_zone = name("c.example.");
    let parent_proof = nsec3_in_zone(
        "c.example.",
        "x.example.",
        false,
        &[RecordType::NS],
        "example.",
    );
    let parent_only = denial(
        query.clone(),
        ResponseCode::NoError,
        vec![parent_proof.clone()],
    )
    .await
    .unwrap();
    assert!(parent_only.metadata.authentic_data);

    // S05-VALIDATION-002/R8198-DS-CUT/child-apex-no-ds: a child-signed apex
    // NSEC3 cannot prove DS absence on the parent side of this direct cut.
    let child_apex = nsec3_in_zone(
        "c.example.",
        "x.example.",
        false,
        &[RecordType::NS, RecordType::SOA],
        "c.example.",
    );
    assert!(
        configured_with_parent_and_child_nsec3(
            &query,
            parent_zone.clone(),
            child_zone.clone(),
            vec![],
            vec![child_apex],
        )
        .lookup(query.clone(), DnsRequestOptions::default())
        .first_answer()
        .await
        .is_err(),
        "a child-apex NSEC3 cannot authenticate the parent's DS denial"
    );

    // Keep the parent-side closest-encloser match, but make its next hash the
    // exclusive endpoint at H(c.example.). The child-zone interval covers
    // that hash. Combining across zones would incorrectly admit opt-out DS
    // denial for c.example.
    let incomplete_parent = nsec3_in_zone(
        "example.",
        "c.example.",
        false,
        &[RecordType::NS, RecordType::SOA],
        "example.",
    );
    let next_closer_hash = hash_label("c.example.").to_ascii_lowercase();
    let child_cover_start = hash_label("n761.c.example.").to_ascii_lowercase();
    let child_cover_end = hash_label("n4222.c.example.").to_ascii_lowercase();
    assert!(child_cover_start < next_closer_hash);
    assert!(next_closer_hash < child_cover_end);
    let child_cover = nsec3_in_zone(
        "n761.c.example.",
        "n4222.c.example.",
        true,
        &[RecordType::A],
        "c.example.",
    );
    // S05-VALIDATION-002/R8198-DS-CUT/mixed-parent-child: even validly
    // signed parent and child components cannot form one parent-side DS proof.
    assert!(
        configured_with_parent_and_child_nsec3(
            &query,
            parent_zone,
            child_zone,
            vec![incomplete_parent],
            vec![child_cover],
        )
        .lookup(query, DnsRequestOptions::default())
        .first_answer()
        .await
        .is_err(),
        "closest-encloser and next-closer roles cannot be combined across zones"
    );
}

#[tokio::test]
async fn s05_validation_002_ds_opt_out_one_nsec3_can_fill_multiple_roles() {
    // For c.example. DS, H(example.) is the closest-encloser owner and
    // H(c.example.) is the next-closer hash. This synthetic interval contains
    // both names, so one authenticated record fills both proof roles.
    let closest_encloser_hash = hash_label("example.").to_ascii_lowercase();
    let next_closer_hash = hash_label("c.example.").to_ascii_lowercase();
    let complete_data = NSEC3::try_new(
        Nsec3HashAlgorithm::SHA1,
        true,
        12,
        SALT.to_vec(),
        vec![0x60; 20],
        [RecordType::A],
    )
    .unwrap();
    let complete_interval_end = complete_data
        .next_hashed_owner_name_base32()
        .unwrap()
        .to_string()
        .to_ascii_lowercase();
    assert!(closest_encloser_hash < next_closer_hash);
    assert!(next_closer_hash < complete_interval_end);
    let closest_and_next_closer = Record::from_rdata(
        name(&format!("{closest_encloser_hash}.example.")),
        60,
        RData::DNSSEC(DNSSECRData::NSEC3(complete_data)),
    );
    let query = Query::query(name("c.example."), RecordType::DS);
    let complete = denial(
        query.clone(),
        ResponseCode::NoError,
        vec![closest_and_next_closer],
    )
    .await
    .unwrap();
    assert!(!complete.metadata.authentic_data);
    assert_eq!(complete.soa().unwrap().proof(), Proof::Insecure);

    // Remove the matching closest-encloser owner while preserving an
    // opt-out interval that covers the next closer. The candidate must not
    // infer the missing role from the covering record alone.
    let incomplete_data = NSEC3::try_new(
        Nsec3HashAlgorithm::SHA1,
        true,
        12,
        SALT.to_vec(),
        vec![0x60; 20],
        [RecordType::A],
    )
    .unwrap();
    let incomplete_owner = hash_label("ns1.example.");
    let incomplete_end = incomplete_data
        .next_hashed_owner_name_base32()
        .unwrap()
        .to_string()
        .to_ascii_lowercase();
    let missing_cpe_next_closer_hash = hash_label("c.example.").to_ascii_lowercase();
    assert!(incomplete_owner < missing_cpe_next_closer_hash);
    assert!(missing_cpe_next_closer_hash < incomplete_end);
    let incomplete = Record::from_rdata(
        name(&format!("{incomplete_owner}.example.")),
        60,
        RData::DNSSEC(DNSSECRData::NSEC3(incomplete_data)),
    );
    assert!(
        denial(query, ResponseCode::NoError, vec![incomplete])
            .await
            .is_err()
    );
}

#[tokio::test]
async fn s05_validation_002_exact_dname_nodata_preserves_descendant_restrictions() {
    for use_nsec3 in [false, true] {
        let proof = |types: &[RecordType]| {
            if use_nsec3 {
                nsec3("ns1.example.", "x.y.w.example.", false, types)
            } else {
                Record::from_rdata(
                    name("ns1.example."),
                    60,
                    RData::DNSSEC(DNSSECRData::NSEC(NSEC::new_cover_self(
                        name("z.example."),
                        types.iter().copied(),
                    ))),
                )
            }
        };
        let own = denial(
            Query::query(name("ns1.example."), RecordType::A),
            ResponseCode::NoError,
            vec![proof(&[RecordType::DNAME])],
        )
        .await
        .unwrap();
        assert!(own.soa().unwrap().proof().is_secure());

        for (query_type, types) in [
            (RecordType::DNAME, vec![RecordType::DNAME]),
            (RecordType::A, vec![RecordType::CNAME]),
            (RecordType::A, vec![RecordType::NS]),
        ] {
            assert!(
                denial(
                    Query::query(name("ns1.example."), query_type),
                    ResponseCode::NoError,
                    vec![proof(&types)],
                )
                .await
                .is_err()
            );
        }
        assert!(
            denial(
                Query::query(name("child.ns1.example."), RecordType::A),
                ResponseCode::NXDomain,
                vec![proof(&[RecordType::DNAME])]
            )
            .await
            .is_err()
        );
    }
}

#[tokio::test]
async fn s05_validation_002_exact_nsec_cannot_prove_nsec_or_rrsig_absence() {
    // RFC 4035 §5.4 says a validated NSEC proves the existence of itself and
    // its RRSIG independently of the corresponding type-bitmap bits.
    for bitmap in [
        vec![],
        vec![RecordType::A],
        vec![RecordType::NSEC],
        vec![RecordType::RRSIG],
        vec![RecordType::NSEC, RecordType::RRSIG],
    ] {
        for query_type in [RecordType::NSEC, RecordType::RRSIG] {
            let proof = Record::from_rdata(
                name("host.corpus.example."),
                60,
                RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                    name("next.corpus.example."),
                    bitmap.iter().copied(),
                ))),
            );
            let err = denial_in_zone(
                Query::query(name("host.corpus.example."), query_type),
                ResponseCode::NoError,
                vec![proof],
                name("corpus.example."),
            )
            .await
            .unwrap_err();
            assert!(
                matches!(
                    &err,
                    NetError::Dns(DnsError::Nsec {
                        proof: Proof::Bogus,
                        ..
                    })
                ),
                "an exact validated NSEC must classify {query_type} NODATA as bogus for bitmap {bitmap:?}, got {err:?}"
            );
        }
    }
}

#[tokio::test]
async fn s05_validation_002_nsec_exact_owner_corpus_controls() {
    let owner = "host.corpus.example.";
    let next = "next.corpus.example.";

    let missing = denial_in_zone(
        Query::query(name(owner), RecordType::MX),
        ResponseCode::NoError,
        vec![nsec(owner, next, &[RecordType::A])],
        name("corpus.example."),
    )
    .await
    .unwrap();
    assert!(missing.soa().unwrap().proof().is_secure());

    for (query_type, bitmap, response_code) in [
        (RecordType::A, vec![RecordType::A], ResponseCode::NoError),
        (
            RecordType::MX,
            vec![RecordType::CNAME],
            ResponseCode::NoError,
        ),
        (RecordType::MX, vec![RecordType::A], ResponseCode::NXDomain),
    ] {
        assert!(
            denial_in_zone(
                Query::query(name(owner), query_type),
                response_code,
                vec![nsec(owner, next, &bitmap)],
                name("corpus.example."),
            )
            .await
            .is_err(),
            "NSEC exact-owner control must reject {query_type}, bitmap {bitmap:?}, {response_code}"
        );
    }

    let mut foreign_class_query = Query::query(name(owner), RecordType::MX);
    foreign_class_query.set_query_class(DNSClass::CH);
    assert!(
        denial_in_zone(
            foreign_class_query,
            ResponseCode::NoError,
            vec![nsec(owner, next, &[RecordType::A])],
            name("corpus.example."),
        )
        .await
        .is_err(),
        "an IN NSEC cannot prove NODATA for a CH query"
    );
}

#[tokio::test]
async fn s05_validation_002_nsec_name_error_corpus_controls() {
    let corpus_zone = name("corpus.example.");
    let absent = name("absent.corpus.example.");

    let complete = denial_in_zone(
        Query::query(absent.clone(), RecordType::A),
        ResponseCode::NXDomain,
        vec![
            nsec("a.corpus.example.", "z.corpus.example.", &[RecordType::A]),
            nsec(
                "corpus.example.",
                "a.corpus.example.",
                &[RecordType::NS, RecordType::SOA],
            ),
        ],
        corpus_zone.clone(),
    )
    .await
    .unwrap();
    assert!(complete.metadata.authentic_data);
    assert_eq!(complete.metadata.response_code, ResponseCode::NXDomain);

    let wildcard_only = nsec(
        "corpus.example.",
        "a.corpus.example.",
        &[RecordType::NS, RecordType::SOA],
    );
    assert!(
        denial_in_zone(
            Query::query(name("absent.branch.corpus.example."), RecordType::A),
            ResponseCode::NXDomain,
            vec![wildcard_only],
            corpus_zone.clone(),
        )
        .await
        .is_err(),
        "wildcard absence without query-name coverage is incomplete"
    );

    let query_only = nsec("a.corpus.example.", "z.corpus.example.", &[RecordType::A]);
    assert!(
        denial_in_zone(
            Query::query(absent.clone(), RecordType::A),
            ResponseCode::NXDomain,
            vec![query_only],
            corpus_zone.clone(),
        )
        .await
        .is_err(),
        "query-name coverage without wildcard absence is incomplete"
    );

    let deeper = denial_in_zone(
        Query::query(name("absent.branch.corpus.example."), RecordType::A),
        ResponseCode::NXDomain,
        vec![
            nsec(
                "a.branch.corpus.example.",
                "z.branch.corpus.example.",
                &[RecordType::A],
            ),
            nsec(
                "branch.corpus.example.",
                "a.branch.corpus.example.",
                &[RecordType::A],
            ),
        ],
        corpus_zone.clone(),
    )
    .await
    .unwrap();
    assert!(deeper.metadata.authentic_data);

    let wildcard_exists = denial_in_zone(
        Query::query(absent.clone(), RecordType::A),
        ResponseCode::NXDomain,
        vec![
            nsec("a.corpus.example.", "z.corpus.example.", &[RecordType::A]),
            nsec("*.corpus.example.", "a.corpus.example.", &[RecordType::A]),
        ],
        corpus_zone.clone(),
    )
    .await;
    assert!(
        wildcard_exists.is_err(),
        "NXDOMAIN cannot be authenticated when the applicable wildcard exists"
    );

    let one_record = denial_in_zone(
        Query::query(absent, RecordType::A),
        ResponseCode::NXDomain,
        vec![nsec(
            "corpus.example.",
            "z.corpus.example.",
            &[RecordType::NS, RecordType::SOA],
        )],
        corpus_zone,
    )
    .await
    .unwrap();
    assert!(one_record.metadata.authentic_data);
}

#[tokio::test]
async fn s05_validation_002_nsec_ent_and_canonical_corpus_controls() {
    let corpus_zone = name("corpus.example.");
    let ent = name("ent.corpus.example.");
    let ent_proof = nsec(
        "a.corpus.example.",
        "leaf.ent.corpus.example.",
        &[RecordType::TXT],
    );

    let nodata = denial_in_zone(
        Query::query(ent.clone(), RecordType::A),
        ResponseCode::NoError,
        vec![ent_proof.clone()],
        corpus_zone.clone(),
    )
    .await
    .unwrap();
    assert!(nodata.metadata.authentic_data);
    assert!(
        denial_in_zone(
            Query::query(ent.clone(), RecordType::A),
            ResponseCode::NXDomain,
            vec![ent_proof.clone()],
            corpus_zone.clone(),
        )
        .await
        .is_err(),
        "a descendant NSEC successor proves the queried name exists as an empty non-terminal"
    );

    let ent_with_parent_wildcard = denial_in_zone(
        Query::query(ent, RecordType::AAAA),
        ResponseCode::NoError,
        vec![
            ent_proof,
            nsec("*.corpus.example.", "a.corpus.example.", &[RecordType::A]),
        ],
        corpus_zone.clone(),
    )
    .await
    .unwrap();
    assert!(ent_with_parent_wildcard.metadata.authentic_data);

    assert!(
        denial_in_zone(
            Query::query(name("z.corpus.example."), RecordType::A),
            ResponseCode::NXDomain,
            vec![nsec(
                "a.corpus.example.",
                "z.corpus.example.",
                &[RecordType::TXT],
            )],
            corpus_zone.clone(),
        )
        .await
        .is_err(),
        "an NSEC successor endpoint is an existing name, not an interval member"
    );

    let wrapped = denial_in_zone(
        Query::query(name("zz.corpus.example."), RecordType::A),
        ResponseCode::NXDomain,
        vec![
            nsec("z.corpus.example.", "corpus.example.", &[RecordType::TXT]),
            nsec(
                "corpus.example.",
                "a.corpus.example.",
                &[RecordType::NS, RecordType::SOA],
            ),
        ],
        corpus_zone.clone(),
    )
    .await
    .unwrap();
    assert!(wrapped.metadata.authentic_data);

    let foreign_query = Query::query(name("absent.corpus.example."), RecordType::A);
    let foreign_wrap = configured_with_foreign_nsec(
        &foreign_query,
        name("other.example."),
        nsec("z.other.example.", "other.example.", &[RecordType::SOA]),
    )
    .lookup(foreign_query, DnsRequestOptions::default())
    .first_answer()
    .await;
    assert!(
        foreign_wrap.is_err(),
        "an independently authenticated unrelated-zone wrap cannot prove corpus.example. nonexistence"
    );

    let parent_interval_query = Query::query(name("absent.corpus.example."), RecordType::A);
    let parent_interval = configured_with_foreign_nsec(
        &parent_interval_query,
        name("example."),
        nsec("a.example.", "z.example.", &[RecordType::A]),
    )
    .lookup(parent_interval_query, DnsRequestOptions::default())
    .first_answer()
    .await;
    assert!(
        parent_interval.is_err(),
        "an authenticated parent-zone interval cannot replace the child-zone proof"
    );

    let one_owner_chain = denial_in_zone(
        Query::query(name("absent.corpus.example."), RecordType::A),
        ResponseCode::NXDomain,
        vec![nsec(
            "corpus.example.",
            "corpus.example.",
            &[RecordType::NS, RecordType::SOA],
        )],
        corpus_zone,
    )
    .await
    .unwrap();
    assert!(one_owner_chain.metadata.authentic_data);
}

#[tokio::test]
async fn s05_validation_002_nsec3_interval_shape_is_checked_after_authentication() {
    for (owner, bytes) in [
        ("short.example.", vec![0; 20]),
        ("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz.example.", vec![0; 20]),
        ("2t7b4g4vsa5smi47k61mv5bv1a22bojr.example.", vec![0; 19]),
        ("2t7b4g4vsa5smi47k61mv5bv1a22bojr.example.", vec![0; 21]),
    ] {
        let proof = Record::from_rdata(
            name(owner),
            60,
            RData::DNSSEC(DNSSECRData::NSEC3(
                NSEC3::try_new(
                    Nsec3HashAlgorithm::SHA1,
                    false,
                    12,
                    SALT.to_vec(),
                    bytes,
                    [RecordType::A],
                )
                .unwrap(),
            )),
        );
        assert!(
            denial(
                Query::query(name("ns1.example."), RecordType::MX),
                ResponseCode::NoError,
                vec![proof]
            )
            .await
            .is_err()
        );
    }
}

#[tokio::test]
async fn s05_validation_002_wildcard_positive_and_nodata_preserve_opt_out_dependence() {
    for opt_out in [false, true] {
        let covering = nsec3("ns2.example.", "*.w.example.", opt_out, &[RecordType::A]);
        let query = Query::query(name("a.z.w.example."), RecordType::A);
        let handle = configured_with_wildcard(
            &query,
            ResponseCode::NoError,
            vec![covering.clone()],
            Some(name("*.w.example.")),
        );
        let positive = handle
            .lookup(query, DnsRequestOptions::default())
            .first_answer()
            .await
            .unwrap();
        assert_eq!(positive.metadata.authentic_data, !opt_out);
        assert_eq!(
            positive
                .answers
                .iter()
                .find(|r| r.record_type() == RecordType::A)
                .unwrap()
                .proof
                .is_secure(),
            !opt_out
        );
        let nodata = denial(
            Query::query(name("a.z.w.example."), RecordType::AAAA),
            ResponseCode::NoError,
            vec![
                nsec3("w.example.", "ns2.example.", false, &[]),
                covering,
                nsec3("*.w.example.", "example.", false, &[RecordType::MX]),
            ],
        )
        .await
        .unwrap();
        assert_eq!(nodata.metadata.authentic_data, !opt_out);
        assert_eq!(nodata.soa().unwrap().proof().is_secure(), !opt_out);
    }
}
#[tokio::test]
async fn s05_validation_002_exact_owner_and_child_cut_flags_have_distinct_rules() {
    for opt_out in [false, true] {
        let exact = nsec3("a.example.", "x.w.example.", opt_out, &[RecordType::NS]);
        let ds = denial(
            Query::query(name("a.example."), RecordType::DS),
            ResponseCode::NoError,
            vec![exact.clone()],
        )
        .await
        .unwrap();
        assert!(ds.metadata.authentic_data);
        assert!(ds.soa().unwrap().proof().is_secure());
        assert!(
            denial(
                Query::query(name("a.example."), RecordType::A),
                ResponseCode::NoError,
                vec![exact]
            )
            .await
            .is_err()
        );
        let child = nsec3(
            "a.example.",
            "x.w.example.",
            opt_out,
            &[RecordType::NS, RecordType::SOA],
        );
        assert!(
            denial(
                Query::query(name("a.example."), RecordType::DS),
                ResponseCode::NoError,
                vec![child]
            )
            .await
            .is_err()
        );
    }
}
#[tokio::test]
async fn s05_validation_002_mixed_nsec3_parameters_cannot_form_one_proof() {
    for changed_salt in [false, true] {
        let mut proofs = name_error(false);
        if let RData::DNSSEC(DNSSECRData::NSEC3(original)) = &proofs[2].data {
            let replacement = NSEC3::try_new(
                Nsec3HashAlgorithm::SHA1,
                false,
                if changed_salt {
                    original.iterations()
                } else {
                    original.iterations() + 1
                },
                if changed_salt {
                    vec![1, 2, 3, 4]
                } else {
                    original.salt().to_vec()
                },
                original.next_hashed_owner_name().to_vec(),
                original.type_bit_maps(),
            )
            .unwrap();
            proofs[2].data = RData::DNSSEC(DNSSECRData::NSEC3(replacement));
        }
        assert!(
            denial(
                Query::query(name("a.c.x.w.example."), RecordType::A),
                ResponseCode::NXDomain,
                proofs
            )
            .await
            .is_err()
        );
    }
}

#[tokio::test]
async fn s05_validation_002_mixed_nsec3_zones_cannot_form_one_proof() {
    let query = Query::query(name("a.c.x.w.example."), RecordType::A);
    let proofs = vec![
        nsec3_in_zone(
            "example.",
            "ns1.example.",
            false,
            &[RecordType::SOA, RecordType::NS],
            "example.",
        ),
        nsec3_in_zone(
            "x.w.other.example.",
            "ai.other.example.",
            false,
            &[RecordType::MX],
            "other.example.",
        ),
    ];
    let err = configured_with_soa(&query, ResponseCode::NXDomain, proofs, None, false)
        .lookup(query, DnsRequestOptions::default())
        .first_answer()
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        NetError::Dns(DnsError::Nsec {
            proof: Proof::Bogus,
            ..
        })
    ));
}

#[tokio::test]
async fn s05_validation_002_native_bound_child_clears_ad_and_preserves_signed_opt_out_data() {
    use base64::Engine;
    use hickory_proto::{dnssec::PublicKey, op::Edns};
    use tdns_engine::Resolve;
    use tdns_transport::{Ingress, Transport};
    use tdns_wire::datagram::Datagram;
    use tokio::{net::UdpSocket, time::Instant};
    for (wildcard, authoritative) in [(false, true), (true, true), (false, false)] {
        let query = Query::query(
            name(if wildcard {
                "a.z.w.example."
            } else {
                "a.c.x.w.example."
            }),
            RecordType::A,
        );
        let (rcode, proofs, owner) = if wildcard {
            (
                ResponseCode::NoError,
                vec![nsec3(
                    "ns2.example.",
                    "*.w.example.",
                    true,
                    &[RecordType::A],
                )],
                Some(name("*.w.example.")),
            )
        } else {
            (ResponseCode::NXDomain, name_error(true), None)
        };
        let handle = configured_with_wildcard(&query, rcode, proofs, owner);
        let messages = handle.inner().messages.clone();
        let key = messages[&(name("example."), RecordType::DNSKEY)].answers[0]
            .try_borrow::<DNSKEY>()
            .unwrap()
            .data()
            .clone();
        let anchor = format!(
            "257 3 15 {}",
            base64::engine::general_purpose::STANDARD.encode(key.public_key().public_bytes())
        );
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut buffer = [0; 4096];
            loop {
                let (n, source) = socket.recv_from(&mut buffer).await.unwrap();
                let request = Message::from_vec(&buffer[..n]).unwrap();
                let question = request.queries[0].clone();
                let mut response =
                    messages[&(question.name().clone(), question.query_type())].clone();
                response.metadata.id = request.metadata.id;
                response.metadata.authoritative = authoritative;
                response.add_query(question);
                socket
                    .send_to(&response.to_vec().unwrap(), source)
                    .await
                    .unwrap();
            }
        });
        let config = serde_json::json!({"views":[{"clients":"127.0.0.0/8","default":{"mode":"udp","address":address,"validate":false},
            "delegations":[{"zone":"example.","address":address,"validate":true,"trust_anchor":anchor}]}]});
        let service = tdns_resolver::Setup::read(config.to_string().as_bytes())
            .unwrap()
            .service;
        let mut request = Message::query();
        request.metadata.recursion_desired = true;
        request.add_query(query);
        let mut edns = Edns::new();
        edns.set_dnssec_ok(true);
        request.set_edns(edns);
        let request = Datagram::decode(&request.to_vec().unwrap()).unwrap();
        let ingress = Ingress {
            peer: "127.0.0.1:53001".parse().unwrap(),
            proxy_peer: None,
            listener: "127.0.0.1:53002".parse().unwrap(),
            transport: Transport::Udp,
            deadline: Instant::now() + Duration::from_secs(2),
        };
        let cut = tdns_engine::Delegation {
            zone: name("example."),
            addresses: vec![address.ip()],
            signers: vec![],
            generation: 1,
        };
        let response = service
            .delegation(&request, ingress, cut)
            .unwrap()
            .await
            .unwrap()
            .unwrap();
        let message = Message::from_vec(&response.encode_public().unwrap()).unwrap();
        assert!(!message.metadata.authentic_data);
        if authoritative {
            assert_eq!(
                message.metadata.response_code, rcode,
                "native reply: {message:?}"
            );
            // S01-RESOURCE-001: the native cache retains this signed reply;
            // the ordinary Hickory caches are measured and unused here.
            let resources = service.resource_monitor().snapshot();
            assert!(resources.cache_entries.is_some_and(|entries| entries > 0));
            assert!(
                resources
                    .cache_reserved_bytes
                    .is_some_and(|bytes| bytes > 0)
            );
            assert!(
                resources
                    .hickory_resolver_instances
                    .is_some_and(|count| count > 0)
            );
            assert_eq!(resources.hickory_resolver_response_cache_entries, Some(0));
            assert_eq!(resources.hickory_resolver_response_cache_capacity, Some(0));
            assert_eq!(resources.hickory_resolver_validation_cache_entries, Some(0));
            assert_eq!(
                resources.hickory_resolver_validation_cache_capacity,
                Some(0)
            );
            assert_eq!(resources.hickory_resolver_mtl_ladder_cache_entries, Some(0));
            assert_eq!(
                resources.hickory_resolver_mtl_ladder_cache_entry_capacity,
                Some(0)
            );
            let records = if wildcard {
                &message.answers
            } else {
                &message.authorities
            };
            assert!(
                records
                    .iter()
                    .any(|rr| rr.record_type() == RecordType::RRSIG)
            );
            assert!(records.iter().any(|rr| rr.record_type()
                == if wildcard {
                    RecordType::A
                } else {
                    RecordType::SOA
                }));
            if !wildcard {
                assert!(
                    records
                        .iter()
                        .any(|rr| rr.record_type() == RecordType::NSEC3)
                );
            }
        } else {
            assert_eq!(message.metadata.response_code, ResponseCode::ServFail);
            assert!(message.answers.is_empty() && message.authorities.is_empty());
        }
        server.abort();
        let _ = server.await;
    }
}
