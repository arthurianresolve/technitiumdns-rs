use super::*;

#[derive(Clone, Copy, Debug)]
enum Case {
    UnsupportedAlgorithm16,
    UnsupportedAlgorithm17,
    MismatchedSupportedAlgorithm18,
    UnsupportedAlgorithm19,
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
            Self::UnsupportedAlgorithm19 | Self::MixedDs19 | Self::UnsupportedSignature19 => 19,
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
        Case::UnsupportedAlgorithm19,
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
        let zone = Arc::clone(&zone);
        let responder: Responder = Arc::new(move |wire, question| {
            let mut reply = zone.respond(Scenario::Signed, wire, question)?;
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
            | Case::UnsupportedAlgorithm19
            | Case::UnsupportedDigest => {
                assert_eq!(result.proof, Some("insecure"));
                assert_eq!(result.rcode, Some(0));
                assert_eq!(result.ad, Some(false));
                assert_eq!(result.ede, Some(0));
            }
            Case::MismatchedSupportedAlgorithm18 => {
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
async fn s05_dnssec_alg_001_supported_algorithms_14_15_and_18_validate_and_reject_bogus_signatures()
{
    let fixture = Fixture::new().await.unwrap();
    for algorithm in [
        hickory_resolver::proto::dnssec::Algorithm::ECDSAP384SHA384,
        hickory_resolver::proto::dnssec::Algorithm::ED25519,
        hickory_resolver::proto::dnssec::Algorithm::MLDSA44,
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
