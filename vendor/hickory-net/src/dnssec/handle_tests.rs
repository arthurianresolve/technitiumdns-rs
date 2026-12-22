//! Tests for [`DnssecDnsHandle`] against a mock upstream returning canned responses.

use std::{
    collections::HashMap,
    net::{Ipv4Addr, Ipv6Addr},
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};

use futures_util::{
    future,
    stream::{self, Stream},
};
use time::OffsetDateTime;

use super::{AuthenticatedDsSignal, DnssecDnsHandle, ResponseDnskeyEntry, ValidationPolicy};
use crate::{
    error::NetError,
    proto::{
        dnssec::{
            crypto::Ed25519SigningKey,
            rdata::{DNSSECRData, DNSKEY, DS, NSEC, RRSIG},
            Algorithm, DigestType, DnssecSigner, Proof, PublicKey, PublicKeyBuf, SigningKey,
            TrustAnchors,
        },
        op::{DnsRequest, DnsRequestOptions, DnsResponse, Message, OpCode, Query, ResponseCode},
        rr::{
            rdata::{A, AAAA, CNAME, NS, SOA},
            DNSClass, LowerName, Name, RData, Record, RecordSet, RecordType, SerialNumber,
        },
    },
    runtime::TokioRuntimeProvider,
    xfer::{DnsHandle, FirstAnswer},
};
use test_support::subscribe;

/// A configured child-zone KSK authenticates the whole DNSKEY RRset, including
/// an unanchored ZSK. No parent DS response is needed for this trust anchor.
#[tokio::test]
async fn anchored_ksk_authenticates_unanchored_dnskey_without_ds() {
    let (handle, queries, zone) = anchored_child_dnskeys(true);
    let response = lookup_dnskeys(&handle, &zone).await.unwrap();
    assert_eq!(response.answers.len(), 3); // two DNSKEYs and their RRSIG
    let keys = response
        .answers
        .iter()
        .filter(|r| r.record_type() == RecordType::DNSKEY)
        .collect::<Vec<_>>();
    assert_eq!(keys.len(), 2);
    assert!(keys.iter().all(|r| r.proof == Proof::Secure));
    assert_eq!(queries.count(&zone, RecordType::DS), 0);
}

/// Merely including an anchored key in the RRset must not authenticate a
/// signature made by an unrelated key.
#[tokio::test]
async fn anchored_ksk_rejects_unanchored_dnskey_signature() {
    let (handle, queries, zone) = anchored_child_dnskeys(false);
    let response = lookup_dnskeys(&handle, &zone).await.unwrap();
    assert!(response.answers.iter().all(|r| r.proof != Proof::Secure));
    assert_eq!(queries.count(&zone, RecordType::DS), 0);
}

/// The ordinary authenticated parent-DS path remains available when the
/// child's DNSKEY has no matching trust anchor.
#[tokio::test]
async fn unanchored_dnskey_authenticates_through_parent_ds() {
    let root = signer(Name::root());
    let child = signer(Name::from_ascii("child.").unwrap());
    let zone = child.signer_name().clone();
    let mut responses = HashMap::new();
    canned_response(
        &mut responses,
        &Name::root(),
        RecordType::DNSKEY,
        sign([dnskey(&root)], &root),
    );
    canned_response(
        &mut responses,
        &zone,
        RecordType::DS,
        sign([ds(&child, &child.key().to_public_key().unwrap())], &root),
    );
    canned_response(
        &mut responses,
        &zone,
        RecordType::DNSKEY,
        sign([dnskey(&child)], &child),
    );
    let (handle, queries) = test_handle(responses, &root);

    let response = lookup_dnskeys(&handle, &zone).await.unwrap();
    assert!(response.answers.iter().any(|r| r.proof == Proof::Secure));
    assert_eq!(queries.count(&zone, RecordType::DS), 1);
}

#[tokio::test]
async fn signed_denial_reuses_live_dnskeys_only_within_one_response() {
    let child = signer(Name::from_ascii("child.").unwrap());
    let zone = child.signer_name().clone();
    for (key_ttl, signature_ttl, per_response) in [(TTL, TTL, 1), (0, TTL, 2), (TTL, 0, 2)] {
        let mut responses = HashMap::new();
        let mut keys = sign([dnskey(&child)], &child);
        keys[0].ttl = key_ttl;
        keys[1].ttl = signature_ttl;
        canned_response(&mut responses, &zone, RecordType::DNSKEY, keys);
        let mut denial = Message::query();
        denial.add_authorities(sign([unsigned_soa(&zone)], &child));
        denial.add_authorities(sign(
            [Record::from_rdata(
                zone.clone(),
                TTL,
                RData::DNSSEC(DNSSECRData::NSEC(NSEC::new_cover_self(
                    zone.clone(),
                    [RecordType::SOA, RecordType::NSEC, RecordType::RRSIG],
                ))),
            )],
            &child,
        ));
        responses.insert((LowerName::from(&zone), RecordType::AAAA), denial);
        let (handle, queries) = test_handle(responses, &child);
        let handle = handle.validation_cache_size(0);
        for attempt in 1..=2 {
            let reply = handle
                .lookup(
                    Query::query(zone.clone(), RecordType::AAAA),
                    DnsRequestOptions::default(),
                )
                .first_answer()
                .await
                .unwrap();
            assert!(reply.answers.is_empty());
            assert_eq!(reply.response_code, ResponseCode::NoError);
            assert_eq!(reply.authorities.len(), 4);
            assert!(reply.authorities.iter().all(|rr| rr.proof == Proof::Secure));
            assert_eq!(
                queries.count(&zone, RecordType::DNSKEY),
                attempt * per_response,
                "DNSKEY queries after response {attempt} with key TTL {key_ttl} and signature TTL {signature_ttl}"
            );
        }
    }
}

#[test]
fn response_dnskeys_require_a_current_authenticated_signature() {
    let child = signer(Name::from_ascii("child.").unwrap());
    let zone = child.signer_name();
    let mut keys = sign([dnskey(&child)], &child);
    keys[0].proof = Proof::Secure;
    let started = std::time::Instant::now();
    let response = |records: Vec<Record>| {
        let mut message = Message::response(0, OpCode::Query);
        message.add_answers(records);
        Arc::new(DnsResponse::from_message(message).unwrap())
    };

    assert!(ResponseDnskeyEntry::from_response(zone, &response(keys.clone()), started).is_none());
    keys[1].proof = Proof::Secure;
    let entry = ResponseDnskeyEntry::from_response(zone, &response(keys.clone()), started).unwrap();
    assert!(entry.is_live(entry.inception, started));
    assert!(!entry.is_live(
        SerialNumber::new(entry.inception.get().wrapping_sub(1)),
        started
    ));
    assert!(!entry.is_live(entry.expiration, started));
    assert!(!entry.is_live(entry.inception, started + Duration::from_secs(TTL.into())));

    keys[0].proof = Proof::Insecure;
    assert!(ResponseDnskeyEntry::from_response(zone, &response(keys), started).is_none());
}

/// Reuse an authenticated positive delegation for the strict-policy check
/// during one request. A later question must check the delegation again.
#[tokio::test]
async fn advertised_pq_policy_reuses_only_current_request_ds_signal() {
    let root = signer(Name::root());
    let zone = Name::from_ascii("child.").unwrap();
    let child = signer(zone.clone());
    let mut responses = HashMap::new();
    canned_response(
        &mut responses,
        &Name::root(),
        RecordType::DNSKEY,
        sign([dnskey(&root)], &root),
    );
    canned_response(
        &mut responses,
        &zone,
        RecordType::DS,
        sign([ds(&child, &child.key().to_public_key().unwrap())], &root),
    );
    canned_response(
        &mut responses,
        &zone,
        RecordType::DNSKEY,
        sign([dnskey(&child)], &child),
    );
    for (record_type, data) in [
        (RecordType::A, RData::A(A(Ipv4Addr::new(192, 0, 2, 1)))),
        (RecordType::AAAA, RData::AAAA(AAAA(Ipv6Addr::LOCALHOST))),
    ] {
        canned_response(
            &mut responses,
            &zone,
            record_type,
            sign([Record::from_rdata(zone.clone(), TTL, data)], &child),
        );
    }
    let (handle, queries) = test_handle(responses, &root);
    let strict = handle.validation_policy(ValidationPolicy::RequireAdvertisedPostQuantum);
    for (record_type, expected_ds_queries) in [(RecordType::A, 1), (RecordType::AAAA, 2)] {
        let reply = strict
            .lookup(
                Query::query(zone.clone(), record_type),
                DnsRequestOptions::default(),
            )
            .first_answer()
            .await
            .unwrap();
        assert!(reply
            .answers
            .iter()
            .any(|r| r.proof == Proof::Secure && r.record_type() == record_type));
        assert_eq!(queries.count(&zone, RecordType::DS), expected_ds_queries);
    }
}

#[tokio::test]
async fn advertised_pq_policy_checks_ds_at_the_explicit_alias_owner() {
    let root = signer(Name::root());
    let target = Name::from_ascii("target.").unwrap();
    let target_signer = signer(target.clone());
    let target_key = pq_public_key(
        include_bytes!("../../../hickory-proto/src/dnssec/testdata/mldsa44_bind_dnskey.wire"),
        Algorithm::MLDSA44,
    );
    let owner = Name::from_ascii("alias.").unwrap();
    let next = Name::from_ascii("www.target.").unwrap();
    let mut responses = HashMap::new();
    canned_response(
        &mut responses,
        root.signer_name(),
        RecordType::DNSKEY,
        sign([dnskey(&root)], &root),
    );
    canned_response(
        &mut responses,
        &target,
        RecordType::DNSKEY,
        sign([dnskey(&target_signer)], &target_signer),
    );
    canned_response(
        &mut responses,
        &target,
        RecordType::DS,
        sign(
            [Record::from_rdata(
                target.clone(),
                TTL,
                RData::DNSSEC(DNSSECRData::DS(
                    DS::from_key(&target_key, &target, DigestType::SHA256).unwrap(),
                )),
            )],
            &root,
        ),
    );
    let alias = sign(
        [Record::from_rdata(
            owner.clone(),
            TTL,
            RData::CNAME(CNAME(next.clone())),
        )],
        &root,
    );
    let denial = sign(
        [Record::from_rdata(
            next,
            TTL,
            RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                target.clone(),
                [RecordType::A, RecordType::NSEC, RecordType::RRSIG],
            ))),
        )],
        &root,
    );
    for (signed, truncated) in [(true, false), (true, true), (false, false)] {
        let mut message = Message::query();
        message.metadata.truncation = truncated;
        if signed {
            message.add_answers(alias.clone());
        } else {
            message.add_answer(alias[0].clone());
        }
        message.add_authorities(sign([unsigned_soa(&target)], &target_signer));
        message.add_authorities(denial.clone());
        let mut responses = responses.clone();
        responses.insert((LowerName::from(&owner), RecordType::DS), message);
        let (handle, queries) = test_handle(responses, &root);
        let strict = handle.validation_policy(ValidationPolicy::RequireAdvertisedPostQuantum);
        let signal = strict
            .has_authenticated_pq_ds(&owner, DnsRequestOptions::default())
            .await;
        if signed && !truncated {
            assert!(!signal.unwrap());
            assert_eq!(queries.count(&target, RecordType::DS), 0);
            assert_eq!(queries.count(&target, RecordType::DNSKEY), 0);
        } else {
            assert!(signal.is_err(), "signed={signed}, truncated={truncated}");
        }
    }
}

#[test]
fn authenticated_ds_signal_checks_ttl_signature_time_and_response_shape() {
    let root = signer(Name::root());
    let zone = Name::from_ascii("child.").unwrap();
    let child = signer(zone.clone());
    let mut records = sign([ds(&child, &child.key().to_public_key().unwrap())], &root);
    for record in &mut records {
        record.proof = Proof::Secure;
    }
    let mut message = Message::response(0, OpCode::Query);
    message.add_answers(records);
    let started = std::time::Instant::now();
    let response = |message| DnsResponse::from_message(message).unwrap();
    let signal =
        AuthenticatedDsSignal::from_response(&response(message.clone()), &zone, started).unwrap();
    assert!(!signal.requires_pq);
    assert!(signal.is_live(signal.inception, started));
    assert!(!signal.is_live(signal.inception, started + Duration::from_secs(TTL.into())));
    assert!(!signal.is_live(signal.expiration, started));
    assert!(!signal.is_live(
        SerialNumber::new(signal.inception.get().wrapping_sub(1)),
        started
    ));

    let mut zero_ttl = message.clone();
    zero_ttl.answers[0].ttl = 0;
    let zero = AuthenticatedDsSignal::from_response(&response(zero_ttl), &zone, started).unwrap();
    assert!(!zero.is_live(zero.inception, started));

    let mut insecure = message.clone();
    insecure.answers[0].proof = Proof::Insecure;
    assert!(AuthenticatedDsSignal::from_response(&response(insecure), &zone, started).is_none());
    let unrelated = Name::from_ascii("another.").unwrap();
    assert!(
        AuthenticatedDsSignal::from_response(&response(message.clone()), &unrelated, started)
            .is_none()
    );
    message.metadata.truncation = true;
    assert!(AuthenticatedDsSignal::from_response(&response(message), &zone, started).is_none());
}

/// S05-PQ-DNSSEC-001 (Q044): BIND's independently signed algorithm-18 DNSKEY
/// and A wire RRsets must validate through a signed parent DS, not only a
/// local child trust anchor.
#[tokio::test]
async fn bind_mldsa44_rrsets_authenticate_through_parent_ds() {
    let zone = Name::from_ascii("example.test.").unwrap();
    let leaf = Name::from_ascii("www.example.test.").unwrap();
    let dnskey_reply = Message::from_vec(include_bytes!(
        "../../../hickory-proto/src/dnssec/testdata/mldsa44_bind_dnskey.wire"
    ))
    .unwrap();
    let leaf_reply = Message::from_vec(include_bytes!(
        "../../../hickory-proto/src/dnssec/testdata/mldsa44_bind_a.wire"
    ))
    .unwrap();
    let ksk = dnskey_reply
        .answers
        .iter()
        .filter_map(|record| record.try_borrow::<DNSKEY>())
        .find(|key| key.data().calculate_key_tag().unwrap() == 44831)
        .unwrap()
        .data()
        .public_key()
        .clone();

    for policy in [
        ValidationPolicy::AnyValid,
        ValidationPolicy::RequireAdvertisedPostQuantum,
    ] {
        for (valid_ds, valid_signature, expected) in [
            (true, true, Proof::Secure),
            (false, true, Proof::Bogus),
            (true, false, Proof::Bogus),
        ] {
            let parent = signer(Name::root());
            let mut responses = HashMap::new();
            let test = Name::from_ascii("test.").unwrap();
            canned_no_ds_response(&mut responses, &test, &parent, []);
            canned_response(
                &mut responses,
                &Name::root(),
                RecordType::DNSKEY,
                sign([dnskey(&parent)], &parent),
            );
            let ds_key = if valid_ds {
                ksk.clone()
            } else {
                signer(zone.clone()).key().to_public_key().unwrap()
            };
            let ds = DS::from_key(&ds_key, &zone, DigestType::SHA256).unwrap();
            canned_response(
                &mut responses,
                &zone,
                RecordType::DS,
                sign(
                    [Record::from_rdata(
                        zone.clone(),
                        TTL,
                        RData::DNSSEC(DNSSECRData::DS(ds)),
                    )],
                    &parent,
                ),
            );
            canned_response(
                &mut responses,
                &zone,
                RecordType::DNSKEY,
                dnskey_reply.answers.clone(),
            );
            let mut leaf_answers = leaf_reply.answers.clone();
            if !valid_signature {
                let signature = leaf_answers
                    .iter_mut()
                    .find(|record| record.record_type() == RecordType::RRSIG)
                    .unwrap();
                let RData::DNSSEC(DNSSECRData::RRSIG(rrsig)) = &mut signature.data else {
                    unreachable!();
                };
                let mut corrupted = rrsig.sig().to_vec();
                corrupted[100] ^= 1;
                *rrsig = RRSIG::from_sig(rrsig.input().clone(), corrupted);
            }
            canned_response(&mut responses, &leaf, RecordType::A, leaf_answers);
            let (handle, queries) = test_handle(responses, &parent);
            let handle = handle.validation_policy(policy);
            let reply = handle
                .lookup(
                    Query::query(leaf.clone(), RecordType::A),
                    DnsRequestOptions::default(),
                )
                .first_answer()
                .await
                .unwrap();
            let answer = reply
                .answers
                .iter()
                .find(|record| record.record_type() == RecordType::A)
                .unwrap();
            assert_eq!(
                answer.proof, expected,
                "policy={policy:?} DS={valid_ds} signature={valid_signature}"
            );
            assert_eq!(queries.count(&zone, RecordType::DS), 1);
        }
    }
}

/// S05-PQ-DNSSEC-002 (Q044): a classical ancestor signature must not bypass a
/// delegated zone's authenticated post-quantum DS requirement. Ordinary DNSSEC
/// still accepts the same cryptographically valid signature; the local strict
/// policy rejects it because validation did not pass through the delegated PQ
/// key set.
#[tokio::test]
async fn advertised_pq_policy_rejects_ancestor_signature_below_pq_delegation() {
    let zone = Name::from_ascii("example.test.").unwrap();
    let leaf = Name::from_ascii("www.example.test.").unwrap();
    for (algorithm, dnskey_wire) in [
        (
            Algorithm::MLDSA44,
            include_bytes!("../../../hickory-proto/src/dnssec/testdata/mldsa44_bind_dnskey.wire")
                .as_slice(),
        ),
        (
            Algorithm::MTLMLDSA44,
            include_bytes!("../../../hickory-proto/src/dnssec/testdata/mtl_dnskey.wire").as_slice(),
        ),
    ] {
        let dnskey_reply = Message::from_vec(dnskey_wire).unwrap();
        let pq_key = dnskey_reply
            .answers
            .iter()
            .filter_map(|record| record.try_borrow::<DNSKEY>())
            .find(|key| key.data().public_key().algorithm() == algorithm)
            .unwrap()
            .data()
            .public_key()
            .clone();

        let parent = signer(Name::root());
        let child = signer(zone.clone());
        let mut responses = HashMap::new();
        let test = Name::from_ascii("test.").unwrap();
        canned_response(
            &mut responses,
            &Name::root(),
            RecordType::DNSKEY,
            sign([dnskey(&parent)], &parent),
        );
        canned_no_ds_response(&mut responses, &test, &parent, []);
        canned_response(
            &mut responses,
            &zone,
            RecordType::DNSKEY,
            sign([dnskey(&child)], &child),
        );
        canned_no_ds_response(&mut responses, &leaf, &child, [RecordType::A]);
        canned_response(
            &mut responses,
            &zone,
            RecordType::DS,
            sign(
                [
                    Record::from_rdata(
                        zone.clone(),
                        TTL,
                        RData::DNSSEC(DNSSECRData::DS(
                            DS::from_key(&pq_key, &zone, DigestType::SHA256).unwrap(),
                        )),
                    ),
                    ds(&child, &child.key().to_public_key().unwrap()),
                ],
                &parent,
            ),
        );
        canned_response(
            &mut responses,
            &leaf,
            RecordType::A,
            sign(
                [Record::from_rdata(
                    leaf.clone(),
                    TTL,
                    RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
                )],
                &parent,
            ),
        );

        for (policy, expected) in [
            (ValidationPolicy::AnyValid, Proof::Secure),
            (ValidationPolicy::RequireAdvertisedPostQuantum, Proof::Bogus),
        ] {
            let (handle, queries) = test_handle(responses.clone(), &parent);
            let handle = handle.validation_policy(policy);
            let reply = handle
                .lookup(
                    Query::query(leaf.clone(), RecordType::A),
                    DnsRequestOptions::default(),
                )
                .first_answer()
                .await
                .unwrap();
            let answer = reply
                .answers
                .iter()
                .find(|record| record.record_type() == RecordType::A)
                .unwrap();
            assert_eq!(
                answer.proof, expected,
                "algorithm={algorithm:?} policy={policy:?}"
            );
            if policy == ValidationPolicy::RequireAdvertisedPostQuantum {
                assert!(queries.count(&leaf, RecordType::DS) >= 1);
                assert!(queries.count(&zone, RecordType::DS) >= 1);
                assert_eq!(queries.count(&zone, RecordType::NS), 0);
            } else {
                assert_eq!(queries.count(&leaf, RecordType::DS), 0);
                assert_eq!(queries.count(&zone, RecordType::DS), 0);
            }
        }
    }
}

/// S05-PQ-DNSSEC-002 (Q044): a delegation's parent-side NS and DS RRsets are
/// authenticated by the parent. A PQ DS at the child must not make those
/// parent-side records require the child's PQ key for either PQ algorithm.
#[tokio::test]
async fn advertised_pq_policy_preserves_parent_signed_delegation_records() {
    let zone = Name::from_ascii("example.test.").unwrap();
    for (algorithm, dnskey_wire) in [
        (
            Algorithm::MLDSA44,
            include_bytes!("../../../hickory-proto/src/dnssec/testdata/mldsa44_bind_dnskey.wire")
                .as_slice(),
        ),
        (
            Algorithm::MTLMLDSA44,
            include_bytes!("../../../hickory-proto/src/dnssec/testdata/mtl_dnskey.wire").as_slice(),
        ),
    ] {
        let pq_key = pq_public_key(dnskey_wire, algorithm);
        for (record_type, record) in [
            (
                RecordType::NS,
                Record::from_rdata(
                    zone.clone(),
                    TTL,
                    RData::NS(NS(Name::from_ascii("ns.example.test.").unwrap())),
                ),
            ),
            (
                RecordType::DS,
                Record::from_rdata(
                    zone.clone(),
                    TTL,
                    RData::DNSSEC(DNSSECRData::DS(
                        DS::from_key(&pq_key, &zone, DigestType::SHA256).unwrap(),
                    )),
                ),
            ),
        ] {
            let parent = signer(Name::root());
            let test = Name::from_ascii("test.").unwrap();
            let mut responses = HashMap::new();
            canned_response(
                &mut responses,
                &Name::root(),
                RecordType::DNSKEY,
                sign([dnskey(&parent)], &parent),
            );
            canned_no_ds_response(&mut responses, &test, &parent, []);
            if record_type == RecordType::NS {
                let ds = Record::from_rdata(
                    zone.clone(),
                    TTL,
                    RData::DNSSEC(DNSSECRData::DS(
                        DS::from_key(&pq_key, &zone, DigestType::SHA256).unwrap(),
                    )),
                );
                canned_response(&mut responses, &zone, RecordType::DS, sign([ds], &parent));
            }
            canned_response(&mut responses, &zone, record_type, sign([record], &parent));
            let (handle, queries) = test_handle(responses, &parent);
            let handle = handle.validation_policy(ValidationPolicy::RequireAdvertisedPostQuantum);

            let response = handle
                .lookup(
                    Query::query(zone.clone(), record_type),
                    DnsRequestOptions::default(),
                )
                .first_answer()
                .await
                .unwrap();
            let rrset = response
                .answers
                .iter()
                .find(|record| record.record_type() == record_type)
                .unwrap();
            assert_eq!(
                rrset.proof,
                Proof::Secure,
                "algorithm={algorithm:?} record_type={record_type}"
            );
            assert_eq!(
                queries.count(&zone, RecordType::DS),
                usize::from(record_type == RecordType::DS)
            );
        }
    }
}

/// S05-PQ-DNSSEC-002 (Q044): a configured PQ trust anchor below the RRSIG
/// signer also prevents a classical ancestor signature from bypassing policy.
#[tokio::test]
async fn advertised_pq_anchor_rejects_ancestor_signature_below_anchor() {
    let zone = Name::from_ascii("example.test.").unwrap();
    let leaf = Name::from_ascii("www.example.test.").unwrap();
    for (algorithm, dnskey_wire) in [
        (
            Algorithm::MLDSA44,
            include_bytes!("../../../hickory-proto/src/dnssec/testdata/mldsa44_bind_dnskey.wire")
                .as_slice(),
        ),
        (
            Algorithm::MTLMLDSA44,
            include_bytes!("../../../hickory-proto/src/dnssec/testdata/mtl_dnskey.wire").as_slice(),
        ),
    ] {
        let pq_key = pq_public_key(dnskey_wire, algorithm);
        let parent = signer(Name::root());
        let mut responses = HashMap::new();
        canned_response(
            &mut responses,
            &Name::root(),
            RecordType::DNSKEY,
            sign([dnskey(&parent)], &parent),
        );
        canned_no_ds_response(&mut responses, &leaf, &parent, [RecordType::A]);
        canned_response(
            &mut responses,
            &leaf,
            RecordType::A,
            sign(
                [Record::from_rdata(
                    leaf.clone(),
                    TTL,
                    RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
                )],
                &parent,
            ),
        );

        let mut anchors = TrustAnchors::empty();
        anchors.insert(&parent.key().to_public_key().unwrap());
        anchors.insert_with_name(&pq_key, LowerName::from(&zone));
        let (handle, queries) = test_handle_with_anchors(responses, anchors);
        let strict = handle
            .clone()
            .validation_policy(ValidationPolicy::RequireAdvertisedPostQuantum);

        for (policy_handle, expected) in [
            (&handle, Proof::Secure),
            (&strict, Proof::Bogus),
            (&handle, Proof::Secure),
            (&strict, Proof::Bogus),
        ] {
            let reply = policy_handle
                .lookup(
                    Query::query(leaf.clone(), RecordType::A),
                    DnsRequestOptions::default(),
                )
                .first_answer()
                .await
                .unwrap();
            let answer = reply
                .answers
                .iter()
                .find(|record| record.record_type() == RecordType::A)
                .unwrap();
            assert_eq!(answer.proof, expected, "algorithm={algorithm:?}");
        }
        assert!(queries.count(&leaf, RecordType::DS) >= 1);
        assert_eq!(queries.count(&zone, RecordType::DS), 0);
    }
}

/// S05-PQ-DNSSEC-002: an authenticated, usable PQ DS is an explicit policy
/// signal, even when a classical path is independently valid. A spare RRSIG
/// or an unsupported algorithm/digest must not activate that requirement.
#[tokio::test]
async fn advertised_pq_policy_keeps_classical_zones_and_isolates_warm_cache() {
    let zone = Name::from_ascii("pq-policy.example.").unwrap();
    let leaf = Name::from_ascii("www.pq-policy.example.").unwrap();
    for (algorithm, digest, expected) in [
        (None, DigestType::SHA256, Proof::Secure),
        (
            Some(Algorithm::Unknown(16)),
            DigestType::SHA256,
            Proof::Secure,
        ),
        (
            Some(Algorithm::Unknown(17)),
            DigestType::SHA256,
            Proof::Secure,
        ),
        (Some(Algorithm::MLDSA44), DigestType::SHA256, Proof::Bogus),
        (
            Some(Algorithm::MTLMLDSA44),
            DigestType::SHA256,
            Proof::Bogus,
        ),
        (
            Some(Algorithm::MLDSA44),
            DigestType::Unknown(250),
            Proof::Secure,
        ),
    ] {
        let parent = signer(Name::root());
        let child = signer(zone.clone());
        let mut responses = HashMap::new();
        let example = Name::from_ascii("example.").unwrap();
        canned_no_ds_response(&mut responses, &example, &parent, []);
        canned_no_ds_response(&mut responses, &leaf, &child, [RecordType::A]);
        canned_response(
            &mut responses,
            &Name::root(),
            RecordType::DNSKEY,
            sign([dnskey(&parent)], &parent),
        );
        let ds = DS::from_key(
            &child.key().to_public_key().unwrap(),
            &zone,
            DigestType::SHA256,
        )
        .unwrap();
        let mut records = vec![Record::from_rdata(
            zone.clone(),
            TTL,
            RData::DNSSEC(DNSSECRData::DS(ds.clone())),
        )];
        if let Some(algorithm) = algorithm {
            records.push(Record::from_rdata(
                zone.clone(),
                TTL,
                RData::DNSSEC(DNSSECRData::DS(DS::new(
                    ds.key_tag(),
                    algorithm,
                    digest,
                    ds.digest().to_vec(),
                ))),
            ));
        }
        canned_response(
            &mut responses,
            &zone,
            RecordType::DS,
            sign(records, &parent),
        );
        canned_response(
            &mut responses,
            &zone,
            RecordType::DNSKEY,
            sign([dnskey(&child)], &child),
        );
        let mut answers = sign(
            [Record::from_rdata(
                leaf.clone(),
                TTL,
                RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
            )],
            &child,
        );
        // An unauthenticated extra PQ signature alone is not a policy signal.
        let sig = answers
            .iter()
            .find_map(|r| r.try_borrow::<RRSIG>())
            .unwrap();
        let mut input = sig.data().input().clone();
        input.algorithm = Algorithm::MLDSA44;
        answers.push(Record::from_rdata(
            leaf.clone(),
            TTL,
            RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(input, vec![0; 2420]))),
        ));
        canned_response(&mut responses, &leaf, RecordType::A, answers);
        let (ordinary, _) = test_handle(responses, &parent);
        // Deliberately share the validation cache across policy variants.
        let strict = ordinary
            .clone()
            .validation_policy(ValidationPolicy::RequireAdvertisedPostQuantum);
        for (handle, proof) in [
            (&ordinary, Proof::Secure),
            (&strict, expected),
            (&ordinary, Proof::Secure),
            (&strict, expected),
        ] {
            let reply = handle
                .lookup(
                    Query::query(leaf.clone(), RecordType::A),
                    DnsRequestOptions::default(),
                )
                .first_answer()
                .await
                .unwrap();
            let answer = reply
                .answers
                .iter()
                .find(|r| r.record_type() == RecordType::A)
                .unwrap();
            assert_eq!(
                answer.proof, proof,
                "algorithm={algorithm:?} digest={digest:?}"
            );
        }
    }
}

/// Q044: independently produced MTL wire data includes a full AAAA signature
/// before a condensed A signature, while the A data occurs first. RRset grouping
/// must not make validation depend on the order in which the two sets are visited.
#[tokio::test]
async fn mtl_response_ladder_authenticates_condensed_rrset_through_parent_ds() {
    use crate::proto::dnssec::Verifier as _;

    let zone = Name::from_ascii("mtl.example.").unwrap();
    let leaf = Name::from_ascii("www.mtl.example.").unwrap();
    let dnskeys = Message::from_vec(include_bytes!(
        "../../../hickory-proto/src/dnssec/testdata/mtl_dnskey.wire"
    ))
    .unwrap();
    let key = dnskeys
        .answers
        .iter()
        .find_map(|r| r.try_borrow::<DNSKEY>())
        .unwrap()
        .data()
        .clone();
    assert_eq!(key.calculate_key_tag().unwrap(), 11162);
    let full =
        include_bytes!("../../../hickory-proto/src/dnssec/testdata/mtl_full.wire").as_slice();
    let deduplicated =
        include_bytes!("../../../hickory-proto/src/dnssec/testdata/mtl_deduplicated.wire")
            .as_slice();
    for policy in [
        ValidationPolicy::AnyValid,
        ValidationPolicy::RequireAdvertisedPostQuantum,
    ] {
        for (wire, valid_ds, valid_ladder, expected) in [
            (deduplicated, true, true, Proof::Secure),
            (full, true, true, Proof::Secure),
            (deduplicated, false, true, Proof::Bogus),
            (deduplicated, true, false, Proof::Bogus),
        ] {
            let parent = signer(Name::root());
            let mut responses = HashMap::new();
            let example = Name::from_ascii("example.").unwrap();
            canned_no_ds_response(&mut responses, &example, &parent, []);
            canned_response(
                &mut responses,
                &Name::root(),
                RecordType::DNSKEY,
                sign([dnskey(&parent)], &parent),
            );
            let public = if valid_ds {
                key.public_key().clone()
            } else {
                signer(zone.clone()).key().to_public_key().unwrap()
            };
            let ds = DS::from_key(&public, &zone, DigestType::SHA256).unwrap();
            canned_response(
                &mut responses,
                &zone,
                RecordType::DS,
                sign(
                    [Record::from_rdata(
                        zone.clone(),
                        TTL,
                        RData::DNSSEC(DNSSECRData::DS(ds)),
                    )],
                    &parent,
                ),
            );
            canned_response(
                &mut responses,
                &zone,
                RecordType::DNSKEY,
                dnskeys.answers.clone(),
            );
            let mut answer = Message::from_vec(wire).unwrap();
            if !valid_ladder {
                for record in &mut answer.answers {
                    if let RData::DNSSEC(DNSSECRData::RRSIG(sig)) = &mut record.data {
                        if sig.input().type_covered == RecordType::AAAA {
                            let mut bytes = sig.sig().to_vec();
                            *bytes.last_mut().unwrap() ^= 1;
                            *sig = RRSIG::from_sig(sig.input().clone(), bytes);
                        }
                    }
                }
            }
            canned_response(&mut responses, &leaf, RecordType::A, answer.answers);
            let (handle, queries) = test_handle(responses, &parent);
            let handle = handle.validation_policy(policy);
            let reply = handle
                .lookup(
                    Query::query(leaf.clone(), RecordType::A),
                    DnsRequestOptions::default(),
                )
                .first_answer()
                .await
                .unwrap();
            let a = reply
                .answers
                .iter()
                .find(|r| r.record_type() == RecordType::A)
                .unwrap();
            assert_eq!(
                a.proof,
                expected,
                "DS={valid_ds} ladder={valid_ladder} bytes={}",
                wire.len()
            );
            assert_eq!(queries.count(&zone, RecordType::DS), 1);
            if expected == Proof::Secure {
                let sig = reply
                    .answers
                    .iter()
                    .filter_map(|r| r.try_borrow::<RRSIG>())
                    .find(|r| r.data().input().type_covered == RecordType::A)
                    .unwrap();
                // The returned proof remains independently verifiable even after the
                // other RRset and this resolver's ladder cache are discarded.
                key.verify_rrsig(&leaf, DNSClass::IN, sig.data(), [a].into_iter())
                    .unwrap();
            }
        }
    }
}

fn anchored_child_dnskeys(valid_signature: bool) -> (DnssecDnsHandle<MockHandle>, QueryLog, Name) {
    let ksk = signer(Name::from_ascii("child.").unwrap());
    let zsk = zsk_signer(ksk.signer_name().clone());
    let zone = ksk.signer_name().clone();
    let records = [dnskey(&ksk), dnskey(&zsk)];
    let signed = sign(records, if valid_signature { &ksk } else { &zsk });
    let mut responses = HashMap::new();
    canned_response(&mut responses, &zone, RecordType::DNSKEY, signed);
    let (handle, queries) = test_handle(responses, &ksk);
    (handle, queries, zone)
}

fn signer(name: Name) -> DnssecSigner {
    let key = Ed25519SigningKey::from_pkcs8(&Ed25519SigningKey::generate_pkcs8().unwrap()).unwrap();
    let public_key = key.to_public_key().unwrap();
    DnssecSigner::new(
        DNSKEY::from_key(&public_key),
        Box::new(key),
        name,
        Duration::from_secs(86400),
    )
}

fn zsk_signer(name: Name) -> DnssecSigner {
    let key = Ed25519SigningKey::from_pkcs8(&Ed25519SigningKey::generate_pkcs8().unwrap()).unwrap();
    let public_key = key.to_public_key().unwrap();
    DnssecSigner::new(
        DNSKEY::new(true, false, false, public_key),
        Box::new(key),
        name,
        Duration::from_secs(86400),
    )
}

fn pq_public_key(wire: &[u8], algorithm: Algorithm) -> PublicKeyBuf {
    Message::from_vec(wire)
        .unwrap()
        .answers
        .iter()
        .filter_map(|record| record.try_borrow::<DNSKEY>())
        .find(|key| key.data().public_key().algorithm() == algorithm)
        .unwrap()
        .data()
        .public_key()
        .clone()
}

fn canned_response(
    responses: &mut HashMap<(LowerName, RecordType), Message>,
    name: &Name,
    record_type: RecordType,
    answers: Vec<Record>,
) {
    let mut message = Message::query();
    message.metadata.response_code = ResponseCode::NoError;
    message.add_answers(answers);
    responses.insert((LowerName::from(name), record_type), message);
}

fn canned_no_ds_response(
    responses: &mut HashMap<(LowerName, RecordType), Message>,
    name: &Name,
    signer: &DnssecSigner,
    existing_types: impl IntoIterator<Item = RecordType>,
) {
    let nsec = Record::from_rdata(
        name.clone(),
        TTL,
        RData::DNSSEC(DNSSECRData::NSEC(NSEC::new_cover_self(
            signer.signer_name().clone(),
            existing_types,
        ))),
    );
    let mut message = Message::query();
    message.metadata.response_code = ResponseCode::NoError;
    message.add_authorities(sign([nsec], signer));
    responses.insert((LowerName::from(name), RecordType::DS), message);
}

fn test_handle(
    responses: HashMap<(LowerName, RecordType), Message>,
    anchor: &DnssecSigner,
) -> (DnssecDnsHandle<MockHandle>, QueryLog) {
    let mut anchors = TrustAnchors::empty();
    anchors.insert_with_name(
        &anchor.key().to_public_key().unwrap(),
        LowerName::from(anchor.signer_name()),
    );
    test_handle_with_anchors(responses, anchors)
}

fn test_handle_with_anchors(
    responses: HashMap<(LowerName, RecordType), Message>,
    anchors: TrustAnchors,
) -> (DnssecDnsHandle<MockHandle>, QueryLog) {
    let queries = QueryLog::default();
    let upstream = MockHandle {
        responses: Arc::new(responses),
        queries: queries.clone(),
    };
    (
        DnssecDnsHandle::with_trust_anchor(upstream, Arc::new(anchors)),
        queries,
    )
}

async fn lookup_dnskeys(
    handle: &DnssecDnsHandle<MockHandle>,
    zone: &Name,
) -> Result<DnsResponse, NetError> {
    handle
        .lookup(
            Query::query(zone.clone(), RecordType::DNSKEY),
            DnsRequestOptions::default(),
        )
        .first_answer()
        .await
}

/// A server answering a DS query for an insecure zone with the child zone's own SOA record
/// (instead of the parent's) must not cause a validation loop, and the zone must be recognized
/// as insecure if its parent zone is insecure.
///
/// Regression test for <https://github.com/hickory-dns/hickory-dns/issues/3974>.
#[tokio::test]
async fn insecure_delegation_with_child_soa_in_ds_response() {
    subscribe();

    let mut fixture = MockHandleBuilder::new(Parent::Insecure);
    let child = Name::from_ascii("child.example.com.").unwrap();
    fixture.respond(&child, RecordType::DS, [], [unsigned_soa(&child)]);
    let (handle, queries) = fixture.build();

    let response = lookup_child_a(&handle).await.unwrap();
    assert_eq!(response.answers[0].proof, Proof::Insecure);
    assert_eq!(
        queries.count(&child, RecordType::DS),
        1,
        "the DS query for the child zone should only be sent once"
    );
}

/// A server answering a DS query for an insecure zone with an empty authority section must
/// still allow the zone to be recognized as insecure if its parent zone is insecure.
///
/// Regression test for <https://github.com/hickory-dns/hickory-dns/issues/3974>.
#[tokio::test]
async fn insecure_delegation_with_empty_ds_response() {
    subscribe();

    let mut fixture = MockHandleBuilder::new(Parent::Insecure);
    let child = Name::from_ascii("child.example.com.").unwrap();
    fixture.respond(&child, RecordType::DS, [], []);
    let (handle, _) = fixture.build();

    let response = lookup_child_a(&handle).await.unwrap();
    assert_eq!(response.answers[0].proof, Proof::Insecure);
}

/// The expected case: a DS query for an insecure zone is answered with the parent zone's SOA
/// record.
#[tokio::test]
async fn insecure_delegation_with_parent_soa_in_ds_response() {
    subscribe();

    let mut fixture = MockHandleBuilder::new(Parent::Insecure);
    let child = Name::from_ascii("child.example.com.").unwrap();
    let parent = Name::from_ascii("example.com.").unwrap();
    fixture.respond(&child, RecordType::DS, [], [unsigned_soa(&parent)]);
    let (handle, _) = fixture.build();

    let response = lookup_child_a(&handle).await.unwrap();
    assert_eq!(response.answers[0].proof, Proof::Insecure);
}

/// If the parent zone is secure, an unauthenticated DS response for the child zone must not be
/// accepted as proof of an insecure delegation, regardless of the SOA record it carries.
#[tokio::test]
async fn bogus_delegation_with_child_soa_in_ds_response() {
    subscribe();

    let mut fixture = MockHandleBuilder::new(Parent::Secure);
    let child = Name::from_ascii("child.example.com.").unwrap();
    fixture.respond(&child, RecordType::DS, [], [unsigned_soa(&child)]);
    let (handle, _) = fixture.build();

    let response = lookup_child_a(&handle).await.unwrap();
    assert_eq!(response.answers[0].proof, Proof::Bogus);
}

/// If the parent zone is secure, an empty DS response for the child zone must not be accepted
/// as proof of an insecure delegation.
#[tokio::test]
async fn bogus_delegation_with_empty_ds_response() {
    subscribe();

    let mut fixture = MockHandleBuilder::new(Parent::Secure);
    let child = Name::from_ascii("child.example.com.").unwrap();
    fixture.respond(&child, RecordType::DS, [], []);
    let (handle, _) = fixture.build();

    let response = lookup_child_a(&handle).await.unwrap();
    assert_eq!(response.answers[0].proof, Proof::Bogus);
}

/// Validation must keep the order of the answer section. The recursor orders a CNAME chain so
/// that it unrolls from the query name (#4013), and clients such as glibc fail the lookup if the
/// address record comes first.
///
/// Regression test for <https://github.com/hickory-dns/hickory-dns/issues/4040>.
#[tokio::test]
async fn cname_chain_order_survives_validation() {
    subscribe();

    let mut fixture = MockHandleBuilder::new(Parent::Insecure);
    let parent = Name::from_ascii("example.com.").unwrap();
    let child = Name::from_ascii("child.example.com.").unwrap();
    let alias = Name::from_ascii("alias.child.example.com.").unwrap();
    let intermediate = Name::from_ascii("intermediate.child.example.com.").unwrap();
    let www = Name::from_ascii("www.child.example.com.").unwrap();
    fixture.respond(&child, RecordType::DS, [], [unsigned_soa(&parent)]);
    fixture.respond(&alias, RecordType::NS, [], []);
    fixture.respond(&intermediate, RecordType::NS, [], []);
    fixture.respond(
        &alias,
        RecordType::A,
        [
            cname(&alias, &intermediate),
            cname(&intermediate, &www),
            a(&www),
        ],
        [],
    );
    let (handle, _) = fixture.build();

    // Three RRsets, so a hash order keeps the chain by chance one time in six: ask repeatedly.
    for _ in 0..20 {
        let response = handle
            .lookup(
                Query::query(alias.clone(), RecordType::A),
                DnsRequestOptions::default(),
            )
            .first_answer()
            .await
            .unwrap();

        let chain = response
            .answers
            .iter()
            .map(|record| (record.name.clone(), record.record_type()))
            .collect::<Vec<_>>();
        assert_eq!(
            chain,
            vec![
                (alias.clone(), RecordType::CNAME),
                (intermediate.clone(), RecordType::CNAME),
                (www.clone(), RecordType::A),
            ]
        );
    }
}

async fn lookup_child_a(handle: &DnssecDnsHandle<MockHandle>) -> Result<DnsResponse, NetError> {
    let name = Name::from_ascii("www.child.example.com.").unwrap();
    handle
        .lookup(
            Query::query(name, RecordType::A),
            DnsRequestOptions::default(),
        )
        .first_answer()
        .await
}

/// A signed root zone and a signed `com.` zone, delegating to `example.com.`, which in turn
/// delegates to `child.example.com.`. Both `example.com.` and `child.example.com.` are unsigned
/// zones, and `www.child.example.com.` has an A record.
///
/// If the `parent` configuration value is [`Parent::Secure`], `com.` zone will include a DS
/// record for the `example.com.` zone, establishing a secure delegation, even though the
/// `example.com.` zone's records are unsigned.
struct MockHandleBuilder {
    root: DnssecSigner,
    responses: HashMap<(LowerName, RecordType), Message>,
}

impl MockHandleBuilder {
    fn new(parent: Parent) -> Self {
        let key =
            Ed25519SigningKey::from_pkcs8(&Ed25519SigningKey::generate_pkcs8().unwrap()).unwrap();
        let public_key = key.to_public_key().unwrap();
        let root = DnssecSigner::new(
            DNSKEY::from_key(&public_key),
            Box::new(key),
            Name::root(),
            Duration::from_secs(86400),
        );

        let mut new = Self {
            root,
            responses: HashMap::default(),
        };

        let key =
            Ed25519SigningKey::from_pkcs8(&Ed25519SigningKey::generate_pkcs8().unwrap()).unwrap();
        let com_public_key = key.to_public_key().unwrap();
        let com = DnssecSigner::new(
            DNSKEY::from_key(&com_public_key),
            Box::new(key),
            Name::from_ascii("com.").unwrap(),
            Duration::from_secs(86400),
        );

        let key =
            Ed25519SigningKey::from_pkcs8(&Ed25519SigningKey::generate_pkcs8().unwrap()).unwrap();
        let example_public_key = key.to_public_key().unwrap();
        let example = DnssecSigner::new(
            DNSKEY::from_key(&example_public_key),
            Box::new(key),
            Name::from_ascii("example.com.").unwrap(),
            Duration::from_secs(86400),
        );

        let child = Name::from_ascii("child.example.com.").unwrap();
        let www = Name::from_ascii("www.child.example.com.").unwrap();

        new.respond(
            &new.root.signer_name().clone(),
            RecordType::DNSKEY,
            sign([dnskey(&new.root)], &new.root),
            [],
        );
        new.respond(
            com.signer_name(),
            RecordType::DS,
            sign([ds(&com, &com_public_key)], &new.root),
            [],
        );
        new.respond(
            com.signer_name(),
            RecordType::DNSKEY,
            sign([dnskey(&com)], &com),
            [],
        );
        new.respond(
            example.signer_name(),
            RecordType::NS,
            [ns(example.signer_name())],
            [],
        );

        match parent {
            Parent::Insecure => {
                let mut authorities = sign([unsigned_soa(com.signer_name())], &com);
                authorities.extend(sign(
                    [Record::from_rdata(
                        example.signer_name().clone(),
                        TTL,
                        RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                            Name::from_ascii("example0.com.").unwrap(),
                            [RecordType::NS, RecordType::RRSIG, RecordType::NSEC],
                        ))),
                    )],
                    &com,
                ));
                new.respond(example.signer_name(), RecordType::DS, [], authorities);
            }
            Parent::Secure => {
                new.respond(
                    example.signer_name(),
                    RecordType::DS,
                    sign([ds(&example, &example_public_key)], &com),
                    [],
                );
            }
        }

        new.respond(&child, RecordType::NS, [ns(&child)], []);
        new.respond(&www, RecordType::NS, [], []);
        new.respond(&www, RecordType::A, [a(&www)], []);
        new
    }

    fn respond(
        &mut self,
        name: &Name,
        record_type: RecordType,
        answers: impl IntoIterator<Item = Record>,
        authorities: impl IntoIterator<Item = Record>,
    ) {
        let mut message = Message::query();
        message.metadata.response_code = ResponseCode::NoError;
        message.add_answers(answers);
        message.add_authorities(authorities);
        self.responses
            .insert((LowerName::from(name), record_type), message);
    }

    fn build(self) -> (DnssecDnsHandle<MockHandle>, QueryLog) {
        let Self { root, responses } = self;
        let queries = QueryLog::default();
        let handle = MockHandle {
            responses: Arc::new(responses),
            queries: queries.clone(),
        };

        let mut anchors = TrustAnchors::empty();
        anchors.insert(&root.key().to_public_key().unwrap());

        (
            DnssecDnsHandle::with_trust_anchor(handle, Arc::new(anchors)),
            queries,
        )
    }
}

#[derive(Clone, Copy)]
enum Parent {
    Insecure,
    Secure,
}

/// Sign the given RRset with this zone's key, returning the records and their RRSIG.
fn sign(records: impl IntoIterator<Item = Record>, signer: &DnssecSigner) -> Vec<Record> {
    let mut records = records.into_iter().collect::<Vec<_>>();
    let first = records.first().expect("RRset must not be empty");
    let mut rrset = RecordSet::with_ttl(first.name.clone(), first.record_type(), TTL);
    for record in &records {
        rrset.insert(record.clone(), 0);
    }

    let inception = OffsetDateTime::now_utc() - Duration::from_secs(3600);
    let rrsig = RRSIG::from_rrset(&rrset, DNSClass::IN, inception, signer).unwrap();
    records.push(Record::from_rdata(
        first.name.clone(),
        TTL,
        RData::DNSSEC(DNSSECRData::RRSIG(rrsig)),
    ));
    records
}

fn ds(signer: &DnssecSigner, pub_key: &PublicKeyBuf) -> Record {
    let ds = DS::from_key(pub_key, signer.signer_name(), DigestType::SHA256).unwrap();
    Record::from_rdata(
        signer.signer_name().clone(),
        TTL,
        RData::DNSSEC(DNSSECRData::DS(ds)),
    )
}

fn dnskey(signer: &DnssecSigner) -> Record {
    Record::from_rdata(
        signer.signer_name().clone(),
        TTL,
        RData::DNSSEC(DNSSECRData::DNSKEY(signer.to_dnskey())),
    )
}

fn unsigned_soa(name: &Name) -> Record {
    Record::from_rdata(
        name.clone(),
        TTL,
        RData::SOA(SOA::new(
            Name::from_ascii("ns.")
                .unwrap()
                .append_domain(name)
                .unwrap(),
            Name::from_ascii("admin.")
                .unwrap()
                .append_domain(name)
                .unwrap(),
            1,
            3600,
            3600,
            3600,
            3600,
        )),
    )
}

fn ns(name: &Name) -> Record {
    Record::from_rdata(
        name.clone(),
        TTL,
        RData::NS(NS(Name::from_ascii("ns.")
            .unwrap()
            .append_domain(name)
            .unwrap())),
    )
}

fn cname(name: &Name, target: &Name) -> Record {
    Record::from_rdata(name.clone(), TTL, RData::CNAME(CNAME(target.clone())))
}

fn a(name: &Name) -> Record {
    Record::from_rdata(name.clone(), TTL, RData::A(A(Ipv4Addr::new(192, 0, 2, 1))))
}

#[derive(Clone, Default)]
struct QueryLog(Arc<Mutex<Vec<Query>>>);

impl QueryLog {
    fn count(&self, name: &Name, record_type: RecordType) -> usize {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|query| &query.name == name && query.query_type == record_type)
            .count()
    }
}

#[derive(Clone)]
struct MockHandle {
    responses: Arc<HashMap<(LowerName, RecordType), Message>>,
    queries: QueryLog,
}

impl DnsHandle for MockHandle {
    type Response = Pin<Box<dyn Stream<Item = Result<DnsResponse, NetError>> + Send>>;
    type Runtime = TokioRuntimeProvider;

    fn send(&self, request: DnsRequest) -> Self::Response {
        let query = request.queries[0].clone();
        self.queries.0.lock().unwrap().push(query.clone());

        let key = (LowerName::from(&query.name), query.query_type);
        let Some(message) = self.responses.get(&key) else {
            return Box::pin(stream::once(future::err(NetError::from(format!(
                "no canned response for {query}"
            )))));
        };

        let mut message = message.clone();
        message.metadata.id = request.metadata.id;
        message.add_query(query);
        let response = DnsResponse::from_message(message.into_response()).unwrap();
        Box::pin(stream::once(future::ok(response)))
    }
}

const TTL: u32 = 3600;
