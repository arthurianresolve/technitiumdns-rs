use super::*;
use std::sync::Mutex;

fn mldsa44_signer_with_seed(name: &str, seed_byte: u8) -> DnssecSigner {
    use ml_dsa::{Keypair, MlDsa44, Seed, SigningKey as MlSigningKey};

    let key = MlSigningKey::<MlDsa44>::from_seed(&Seed::from([seed_byte; 32]));
    let public = PublicKeyBuf::new(key.verifying_key().encode().to_vec(), Algorithm::MLDSA44);
    DnssecSigner::new(
        DNSKEY::from_key(&public),
        Box::new(super::MlDsa44TestKey(key, Algorithm::MLDSA44)),
        Name::from_ascii(name).unwrap(),
        Duration::from_secs(3600),
    )
}

fn publish_mldsa44_ksk_state(
    zone: &mut SignedZone,
    parent: &DnssecSigner,
    ds_keys: &[&DnssecSigner],
    child_keys: &[&DnssecSigner],
    dnskey_signers: &[&DnssecSigner],
    zsk: &DnssecSigner,
    address: Ipv4Addr,
) {
    let owner = Name::from_ascii(QUESTION).unwrap();
    let ds_records = ds_keys.iter().map(|signer| {
        let public = signer.key().to_public_key().unwrap();
        RData::DNSSEC(DNSSECRData::DS(
            DS::from_key(&public, &owner, DigestType::SHA256).unwrap(),
        ))
    });
    zone.ds = signed_rrset_with_ttl(&owner, RecordType::DS, ds_records, &[parent], 1).unwrap();

    let dnskeys = child_keys
        .iter()
        .map(|signer| RData::DNSSEC(DNSSECRData::DNSKEY(signer.to_dnskey())));
    zone.child_key =
        signed_rrset_with_ttl(&owner, RecordType::DNSKEY, dnskeys, dnskey_signers, 1).unwrap();
    zone.leaf =
        signed_rrset_with_ttl(&owner, RecordType::A, [RData::A(A(address))], &[zsk], 1).unwrap();
}

#[derive(Clone, Copy, Debug)]
enum Case {
    UnsupportedAlgorithm16,
    UnsupportedAlgorithm17,
    MismatchedSupportedAlgorithm18,
    MismatchedSupportedAlgorithm19,
    UnsupportedDigest,
    MixedDs16,
    MixedDs17,
    MixedDs18,
    MixedDs19,
    UnsupportedSignature16,
    UnsupportedSignature17,
    UnsupportedSignature18,
    UnsupportedSignature19,
}

impl Case {
    fn unsupported_algorithm(self) -> u8 {
        match self {
            Self::UnsupportedAlgorithm16 | Self::MixedDs16 | Self::UnsupportedSignature16 => 16,
            Self::UnsupportedAlgorithm17 | Self::MixedDs17 | Self::UnsupportedSignature17 => 17,
            Self::MismatchedSupportedAlgorithm19
            | Self::MixedDs19
            | Self::UnsupportedSignature19 => 19,
            Self::MismatchedSupportedAlgorithm18
            | Self::MixedDs18
            | Self::UnsupportedSignature18
            | Self::UnsupportedDigest => 18,
        }
    }

    fn has_supported_ds(self) -> bool {
        matches!(
            self,
            Self::MixedDs16
                | Self::MixedDs17
                | Self::MixedDs18
                | Self::MixedDs19
                | Self::UnsupportedSignature16
                | Self::UnsupportedSignature17
                | Self::UnsupportedSignature18
                | Self::UnsupportedSignature19
        )
    }

    fn has_unsupported_signature(self) -> bool {
        matches!(
            self,
            Self::UnsupportedSignature16
                | Self::UnsupportedSignature17
                | Self::UnsupportedSignature18
                | Self::UnsupportedSignature19
        )
    }
}

fn ds_records(parent: &DnssecSigner, child: &DnssecSigner, case: Case) -> Vec<Record> {
    let owner = child.signer_name();
    let key = child.key().to_public_key().unwrap();
    let valid = DS::from_key(&key, owner, DigestType::SHA256).unwrap();
    let unsupported = DS::new(
        valid.key_tag(),
        if matches!(case, Case::UnsupportedDigest) {
            valid.algorithm()
        } else {
            hickory_resolver::proto::dnssec::Algorithm::Unknown(case.unsupported_algorithm())
        },
        if matches!(case, Case::UnsupportedDigest) {
            DigestType::Unknown(250)
        } else {
            valid.digest_type()
        },
        valid.digest().to_vec(),
    );
    let records = if case.has_supported_ds() {
        vec![valid, unsupported]
    } else if case.has_unsupported_signature() {
        vec![valid]
    } else {
        vec![unsupported]
    };
    let mut rrset = RecordSet::with_ttl(owner.clone(), RecordType::DS, TTL);
    let mut signed_records = Vec::new();
    for ds in records {
        let record = Record::from_rdata(owner.clone(), TTL, RData::DNSSEC(DNSSECRData::DS(ds)));
        rrset.insert(record.clone(), 0);
        signed_records.push(record);
    }
    let signature = RRSIG::from_rrset(
        &rrset,
        DNSClass::IN,
        OffsetDateTime::now_utc() - Duration::from_secs(60),
        parent,
    )
    .unwrap();
    signed_records.push(Record::from_rdata(
        owner.clone(),
        TTL,
        RData::DNSSEC(DNSSECRData::RRSIG(signature)),
    ));
    signed_records
}

#[tokio::test]
async fn s05_pq_dnssec_001_algorithms_16_through_19_follow_unsupported_ds_policy_separately() {
    let fixture = Fixture::new().await.unwrap();
    let parent = zone_signer(PARENT).unwrap();
    let child = zone_signer(QUESTION).unwrap();
    let zone = Arc::new(SignedZone::with_keys(&parent, &child, FIRST_ANSWER).unwrap());

    for case in [
        Case::UnsupportedAlgorithm16,
        Case::UnsupportedAlgorithm17,
        Case::MismatchedSupportedAlgorithm18,
        Case::MismatchedSupportedAlgorithm19,
        Case::UnsupportedDigest,
        Case::MixedDs16,
        Case::MixedDs17,
        Case::MixedDs18,
        Case::MixedDs19,
        Case::UnsupportedSignature16,
        Case::UnsupportedSignature17,
        Case::UnsupportedSignature18,
        Case::UnsupportedSignature19,
    ] {
        let ds = ds_records(&parent, &child, case);
        let anchor = Arc::clone(&zone.anchor);
        let responder_zone = Arc::clone(&zone);
        let responder: Responder = Arc::new(move |wire, question| {
            let mut reply = responder_zone.respond(Scenario::Signed, wire, question)?;
            if question.name().to_ascii() == QUESTION && question.query_type() == RecordType::DS {
                reply.answers = ds.clone();
            }
            if case.has_unsupported_signature()
                && question.name().to_ascii() == QUESTION
                && question.query_type() == RecordType::A
            {
                let signature = reply.answers.iter_mut().find_map(|record| {
                    if let RData::DNSSEC(DNSSECRData::RRSIG(sig)) = &mut record.data {
                        Some(sig)
                    } else {
                        None
                    }
                });
                if let Some(signature) = signature {
                    let mut input = signature.input().clone();
                    input.algorithm = hickory_resolver::proto::dnssec::Algorithm::Unknown(
                        case.unsupported_algorithm(),
                    );
                    *signature = RRSIG::from_sig(input, signature.sig().to_vec());
                }
            }
            Ok(reply)
        });
        let validator = fixture
            .forwarder(Transport::Dot, HOST, true)
            .unwrap()
            .with_trust_anchor(anchor)
            .build()
            .unwrap();
        let adapter = Adapter::HickoryForward(Box::new(validator));
        let (result, trace) = fixture
            .observe_with(Transport::Dot, responder, async {
                match adapter.lookup_message(query()).await {
                    Ok(reply) => read_reply(reply),
                    Err(error)
                        if matches!(
                            error
                                .get_ref()
                                .and_then(|inner| inner.downcast_ref::<NetError>()),
                            Some(NetError::Dns(DnsError::DnssecBogus))
                        ) =>
                    {
                        Ok(Outcome {
                            address: None,
                            proof: None,
                            rcode: None,
                            ad: None,
                            ede: None,
                            signatures: 0,
                            validation_error: Some("dnssec_bogus"),
                        })
                    }
                    Err(error) => Err(error),
                }
            })
            .await
            .unwrap();
        eprintln!("{case:?}: {result:?}; peer queries={}", trace.queries.len());
        match case {
            Case::UnsupportedAlgorithm16
            | Case::UnsupportedAlgorithm17
            | Case::UnsupportedDigest => {
                assert_eq!(result.proof, Some("insecure"));
                assert_eq!(result.rcode, Some(0));
                assert_eq!(result.ad, Some(false));
                assert_eq!(result.ede, Some(0));
            }
            Case::MismatchedSupportedAlgorithm18 | Case::MismatchedSupportedAlgorithm19 => {
                assert_eq!(result.validation_error, Some("dnssec_bogus"));
            }
            Case::MixedDs16 | Case::MixedDs17 | Case::MixedDs18 | Case::MixedDs19 => {
                assert_eq!(result.proof, Some("secure"));
                assert_eq!(result.rcode, Some(0));
                assert_eq!(result.ad, Some(false));
                assert_eq!(result.ede, Some(0));
            }
            Case::UnsupportedSignature16
            | Case::UnsupportedSignature17
            | Case::UnsupportedSignature18
            | Case::UnsupportedSignature19 => {
                assert_eq!(result.validation_error, Some("dnssec_bogus"));
            }
        }
        assert!(
            trace
                .queries
                .iter()
                .any(|row| row.query_type == RecordType::DS)
        );
    }
}

#[tokio::test]
async fn s05_pq_dnssec_001_mldsa44_ksk_rollover_requires_an_authenticated_current_signature() {
    let fixture = Fixture::new().await.unwrap();
    let parent = zone_signer(PARENT).unwrap();
    let zsk = zone_signer(QUESTION).unwrap();
    let old = mldsa44_signer_with_seed(QUESTION, 0x31);
    let new = mldsa44_signer_with_seed(QUESTION, 0x92);
    assert_ne!(old.to_dnskey(), new.to_dnskey());

    let initial = SignedZone::with_keys(&parent, &zsk, FIRST_ANSWER).unwrap();
    let anchor = Arc::clone(&initial.anchor);
    let zone = Arc::new(Mutex::new(initial));
    let responder: Responder = {
        let zone = Arc::clone(&zone);
        Arc::new(move |wire, question| {
            zone.lock()
                .unwrap()
                .respond(Scenario::Signed, wire, question)
        })
    };

    let phases = [
        (
            "initial",
            vec![&old],
            vec![&old, &zsk],
            vec![&old],
            Ipv4Addr::new(192, 0, 2, 31),
            true,
        ),
        (
            "prepublish",
            vec![&old],
            vec![&old, &new, &zsk],
            vec![&old, &new],
            Ipv4Addr::new(192, 0, 2, 32),
            true,
        ),
        (
            "both_ds",
            vec![&old, &new],
            vec![&old, &new, &zsk],
            vec![&old, &new],
            Ipv4Addr::new(192, 0, 2, 33),
            true,
        ),
        (
            "cutover",
            vec![&new],
            vec![&old, &new, &zsk],
            vec![&old, &new],
            Ipv4Addr::new(192, 0, 2, 34),
            true,
        ),
        (
            "retired_signature",
            vec![&new],
            vec![&old, &new, &zsk],
            vec![&old],
            Ipv4Addr::new(192, 0, 2, 35),
            false,
        ),
        (
            "replacement",
            vec![&new],
            vec![&new, &zsk],
            vec![&new],
            Ipv4Addr::new(192, 0, 2, 36),
            true,
        ),
    ];

    let mut builder = fixture
        .forwarder(Transport::Dot, HOST, true)
        .unwrap()
        .with_trust_anchor(Arc::clone(&anchor));
    builder.options_mut().positive_max_ttl = Some(Duration::from_secs(1));
    let resolver = builder.build().unwrap();
    let adapter = Adapter::HickoryForward(Box::new(resolver));

    for (index, (phase, ds_keys, child_keys, dnskey_signers, address, secure)) in
        phases.into_iter().enumerate()
    {
        if index > 0 {
            // Let positive DNS, DS and DNSKEY entries expire before the next
            // publication. The bogus phase also populates the bounded DNSSEC
            // failure cache, so allow that entry to expire before repair.
            let delay = if phase == "replacement" {
                Duration::from_millis(10_200)
            } else {
                Duration::from_millis(1_200)
            };
            tokio::time::sleep(delay).await;
        }
        publish_mldsa44_ksk_state(
            &mut zone.lock().unwrap(),
            &parent,
            &ds_keys,
            &child_keys,
            &dnskey_signers,
            &zsk,
            address,
        );
        let (result, trace) = fixture
            .observe_with(Transport::Dot, Arc::clone(&responder), async {
                match adapter.lookup_message(query()).await {
                    Ok(reply) => read_reply(reply),
                    Err(error)
                        if matches!(
                            error
                                .get_ref()
                                .and_then(|inner| inner.downcast_ref::<NetError>()),
                            Some(NetError::Dns(DnsError::DnssecBogus))
                        ) =>
                    {
                        Ok(Outcome {
                            address: None,
                            proof: None,
                            rcode: None,
                            ad: None,
                            ede: None,
                            signatures: 0,
                            validation_error: Some("dnssec_bogus"),
                        })
                    }
                    Err(error) => Err(error),
                }
            })
            .await
            .unwrap();

        assert!(
            trace
                .queries
                .iter()
                .any(|observation| observation.query_type == RecordType::DS),
            "{phase}: resolver did not obtain the parent DS RRset: {:?}",
            trace.queries
        );
        assert!(
            trace
                .queries
                .iter()
                .any(|observation| observation.query_type == RecordType::DNSKEY),
            "{phase}: resolver did not obtain the child DNSKEY RRset: {:?}",
            trace.queries
        );
        assert!(
            trace
                .queries
                .iter()
                .any(|observation| observation.query_type == RecordType::A),
            "{phase}: resolver reused a cached answer across the publication: {:?}",
            trace.queries
        );
        if secure {
            assert_eq!(result.address, Some(address), "{phase}: {result:?}");
            assert_eq!(result.proof, Some("secure"), "{phase}: {result:?}");
            assert_eq!(result.validation_error, None, "{phase}: {result:?}");
        } else {
            assert_eq!(
                result.validation_error,
                Some("dnssec_bogus"),
                "{phase}: stale KSK signature unexpectedly authenticated the zone"
            );
        }
    }
}

#[tokio::test]
async fn s05_dnssec_alg_001_supported_algorithms_14_15_18_19_validate_and_reject_bogus_signatures()
{
    let fixture = Fixture::new().await.unwrap();
    for algorithm in [
        hickory_resolver::proto::dnssec::Algorithm::ECDSAP384SHA384,
        hickory_resolver::proto::dnssec::Algorithm::ED25519,
        hickory_resolver::proto::dnssec::Algorithm::MLDSA44,
        hickory_resolver::proto::dnssec::Algorithm::MTLMLDSA44,
    ] {
        let parent = zone_signer_with_algorithm(PARENT, algorithm).unwrap();
        let child = zone_signer_with_algorithm(QUESTION, algorithm).unwrap();
        let zone = Arc::new(SignedZone::with_keys(&parent, &child, FIRST_ANSWER).unwrap());

        for scenario in [Scenario::Signed, Scenario::AlteredSignature] {
            let validator = fixture
                .forwarder(Transport::Dot, HOST, true)
                .unwrap()
                .with_trust_anchor(Arc::clone(&zone.anchor))
                .build()
                .unwrap();
            let adapter = Adapter::HickoryForward(Box::new(validator));
            let responder = zone.responder(scenario);
            let (result, _) = fixture
                .observe_with(Transport::Dot, responder, async {
                    match adapter.lookup_message(query()).await {
                        Ok(reply) => read_reply(reply),
                        Err(error)
                            if matches!(
                                error
                                    .get_ref()
                                    .and_then(|inner| inner.downcast_ref::<NetError>()),
                                Some(NetError::Dns(DnsError::DnssecBogus))
                            ) =>
                        {
                            Ok(Outcome {
                                address: None,
                                proof: None,
                                rcode: None,
                                ad: None,
                                ede: None,
                                signatures: 0,
                                validation_error: Some("dnssec_bogus"),
                            })
                        }
                        Err(error) => Err(error),
                    }
                })
                .await
                .unwrap();
            match scenario {
                Scenario::Signed => {
                    assert_eq!(result.address, Some(FIRST_ANSWER));
                    assert_eq!(result.proof, Some("secure"));
                    assert_eq!(result.validation_error, None);
                }
                Scenario::AlteredSignature => {
                    assert_eq!(result.validation_error, Some("dnssec_bogus"));
                }
                _ => unreachable!(),
            }
        }
    }
}

#[tokio::test]
async fn s05_pq_dnssec_001_dual_classical_and_ml_dsa_44_chains() {
    dual_chain_policy(Algorithm::MLDSA44, false).await;
}

#[tokio::test]
async fn s05_pq_dnssec_002_requires_advertised_pq_paths() {
    dual_chain_policy(Algorithm::MLDSA44, true).await;
    dual_chain_policy(Algorithm::MTLMLDSA44, false).await;
    dual_chain_policy(Algorithm::MTLMLDSA44, true).await;
}

async fn dual_chain_policy(pq_algorithm: Algorithm, require_pq: bool) {
    let fixture = Fixture::new().await.unwrap();
    let parent = zone_signer(PARENT).unwrap();
    let classical = zone_signer(QUESTION).unwrap();
    let pq = zone_signer_with_algorithm(QUESTION, pq_algorithm).unwrap();
    let zone = Arc::new(SignedZone::with_keys(&parent, &classical, FIRST_ANSWER).unwrap());
    let owner = classical.signer_name();
    let ds = signed_rrset(
        owner,
        RecordType::DS,
        [&classical, &pq].map(|signer| {
            let public = signer.key().to_public_key().unwrap();
            RData::DNSSEC(DNSSECRData::DS(
                DS::from_key(&public, owner, DigestType::SHA256).unwrap(),
            ))
        }),
        &[&parent],
    )
    .unwrap();
    let dnskeys = signed_rrset(
        owner,
        RecordType::DNSKEY,
        [&classical, &pq].map(|signer| RData::DNSSEC(DNSSECRData::DNSKEY(signer.to_dnskey()))),
        &[&classical, &pq],
    )
    .unwrap();
    let leaf = signed_rrset(
        owner,
        RecordType::A,
        [RData::A(A(FIRST_ANSWER))],
        &[&classical, &pq],
    )
    .unwrap();
    for (name, bad_key, bad_leaf, pq_only_ds, ordinary_secure, strict_secure) in [
        ("both_valid", None, None, false, true, true),
        (
            "classical_dnskey_bad",
            Some(Algorithm::ED25519),
            None,
            false,
            true,
            true,
        ),
        (
            "pq_dnskey_bad",
            Some(pq_algorithm),
            None,
            false,
            true,
            false,
        ),
        ("both_dnskey_bad", None, None, false, false, false),
        (
            "classical_leaf_bad",
            None,
            Some(Algorithm::ED25519),
            false,
            true,
            true,
        ),
        ("pq_leaf_bad", None, Some(pq_algorithm), false, true, false),
        ("both_leaf_bad", None, None, false, false, false),
        ("pq_only_ds", None, None, true, true, true),
        ("pq_anchor_valid", None, None, false, true, true),
        (
            "pq_anchor_bad_leaf",
            None,
            Some(pq_algorithm),
            false,
            true,
            false,
        ),
        (
            "pq_anchor_bad_dnskey",
            Some(pq_algorithm),
            None,
            false,
            false,
            false,
        ),
        (
            "classical_anchor_bad_pq_leaf",
            None,
            Some(pq_algorithm),
            false,
            true,
            true,
        ),
        (
            "classical_anchor_with_parent_bad_pq_leaf",
            None,
            Some(pq_algorithm),
            false,
            true,
            false,
        ),
        ("pq_dnskey_missing", None, None, false, true, false),
        ("pq_leaf_missing", None, None, false, true, false),
        (
            "classical_only_ds",
            None,
            Some(pq_algorithm),
            false,
            true,
            true,
        ),
        (
            "pq_only_ds_bad_pq_dnskey",
            Some(pq_algorithm),
            None,
            true,
            false,
            false,
        ),
    ] {
        let secure = if require_pq {
            strict_secure
        } else {
            ordinary_secure
        };
        let mut keys = dnskeys.clone();
        let mut answer = leaf.clone();
        if let Some(algorithm) = bad_key {
            corrupt_signature(&mut keys, algorithm).unwrap();
        }
        if let Some(algorithm) = bad_leaf {
            corrupt_signature(&mut answer, algorithm).unwrap();
        }
        if name == "both_dnskey_bad" {
            corrupt_signature(&mut keys, Algorithm::ED25519).unwrap();
            corrupt_signature(&mut keys, pq_algorithm).unwrap();
        }
        if name == "both_leaf_bad" {
            corrupt_signature(&mut answer, Algorithm::ED25519).unwrap();
            corrupt_signature(&mut answer, pq_algorithm).unwrap();
        }
        if name == "pq_dnskey_missing" || name == "pq_leaf_missing" {
            let records = if name == "pq_dnskey_missing" {
                &mut keys
            } else {
                &mut answer
            };
            records.retain(|record| {
                !record
                    .try_borrow::<RRSIG>()
                    .is_some_and(|sig| sig.data().input().algorithm == pq_algorithm)
            });
        }
        let ds = if name == "classical_only_ds" {
            signed_rrset(
                owner,
                RecordType::DS,
                [RData::DNSSEC(DNSSECRData::DS(
                    DS::from_key(
                        &classical.key().to_public_key().unwrap(),
                        owner,
                        DigestType::SHA256,
                    )
                    .unwrap(),
                ))],
                &[&parent],
            )
            .unwrap()
        } else if pq_only_ds {
            signed_rrset(
                owner,
                RecordType::DS,
                [RData::DNSSEC(DNSSECRData::DS(
                    DS::from_key(
                        &pq.key().to_public_key().unwrap(),
                        owner,
                        DigestType::SHA256,
                    )
                    .unwrap(),
                ))],
                &[&parent],
            )
            .unwrap()
        } else {
            ds.clone()
        };
        let responder_zone = Arc::clone(&zone);
        let responder: Responder = Arc::new(move |wire, question| {
            let mut reply = responder_zone.respond(Scenario::Signed, wire, question)?;
            if question.name().to_ascii() == QUESTION {
                reply.answers = match question.query_type() {
                    RecordType::DS => ds.clone(),
                    RecordType::DNSKEY => keys.clone(),
                    RecordType::A => answer.clone(),
                    _ => reply.answers,
                };
            }
            Ok(reply)
        });
        let pq_anchor = name.starts_with("pq_anchor_");
        let parent_and_child = name == "classical_anchor_with_parent_bad_pq_leaf";
        let child_anchor = pq_anchor || name == "classical_anchor_bad_pq_leaf" || parent_and_child;
        let anchor = if child_anchor {
            let key = if pq_anchor { &pq } else { &classical };
            let mut anchors = TrustAnchors::empty();
            anchors.insert_with_name(
                &key.key().to_public_key().unwrap(),
                hickory_resolver::proto::rr::LowerName::from(owner),
            );
            if parent_and_child {
                anchors.insert_with_name(
                    &parent.key().to_public_key().unwrap(),
                    hickory_resolver::proto::rr::LowerName::from(parent.signer_name()),
                );
            }
            Arc::new(anchors)
        } else {
            Arc::clone(&zone.anchor)
        };
        let validator = fixture
            .forwarder(Transport::Dot, HOST, true)
            .unwrap()
            .with_validation_policy(if require_pq {
                hickory_resolver::net::dnssec::ValidationPolicy::RequireAdvertisedPostQuantum
            } else {
                hickory_resolver::net::dnssec::ValidationPolicy::AnyValid
            })
            .with_trust_anchor(anchor)
            .build()
            .unwrap();
        let adapter = Adapter::HickoryForward(Box::new(validator));
        let (result, trace) = fixture
            .observe_with(Transport::Dot, responder, async {
                match adapter.lookup_message(query()).await {
                    Ok(reply) => read_reply(reply),
                    Err(error)
                        if matches!(
                            error
                                .get_ref()
                                .and_then(|inner| inner.downcast_ref::<NetError>()),
                            Some(NetError::Dns(DnsError::DnssecBogus))
                        ) =>
                    {
                        Ok(Outcome {
                            address: None,
                            proof: None,
                            rcode: None,
                            ad: None,
                            ede: None,
                            signatures: 0,
                            validation_error: Some("dnssec_bogus"),
                        })
                    }
                    Err(error) => Err(error),
                }
            })
            .await
            .unwrap_or_else(|error| {
                panic!("{pq_algorithm:?} require_pq={require_pq} {name}: {error}")
            });
        assert_eq!(result.proof == Some("secure"), secure, "{name}: {result:?}");
        assert_eq!(
            result.validation_error.is_some(),
            !secure,
            "{name}: {result:?}"
        );
        assert_eq!(
            trace
                .queries
                .iter()
                .any(|row| row.query_type == RecordType::DS),
            !child_anchor || (parent_and_child && require_pq),
            "unexpected parent DS lookup state: {name}",
        );
        assert!(
            trace
                .queries
                .iter()
                .any(|row| row.query_type == RecordType::DNSKEY)
        );
    }
}
