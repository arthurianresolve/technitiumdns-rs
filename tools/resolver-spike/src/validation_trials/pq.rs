use super::*;

#[derive(Clone, Copy, Debug)]
enum Case {
    UnsupportedAlgorithm,
    UnsupportedDigest,
    MixedDs,
    UnsupportedSignature,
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
            hickory_resolver::proto::dnssec::Algorithm::Unknown(18)
        },
        if matches!(case, Case::UnsupportedDigest) {
            DigestType::Unknown(250)
        } else {
            valid.digest_type()
        },
        valid.digest().to_vec(),
    );
    let records = if matches!(case, Case::MixedDs) {
        vec![valid, unsupported]
    } else if matches!(case, Case::UnsupportedSignature) {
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
async fn s05_pq_dnssec_001_unsupported_algorithms_follow_authenticated_ds_policy() {
    let fixture = Fixture::new().await.unwrap();
    let parent = zone_signer(PARENT).unwrap();
    let child = zone_signer(QUESTION).unwrap();
    let zone = Arc::new(SignedZone::with_keys(&parent, &child, FIRST_ANSWER).unwrap());

    for case in [
        Case::UnsupportedAlgorithm,
        Case::UnsupportedDigest,
        Case::MixedDs,
        Case::UnsupportedSignature,
    ] {
        let ds = ds_records(&parent, &child, case);
        let anchor = Arc::clone(&zone.anchor);
        let zone = Arc::clone(&zone);
        let responder: Responder = Arc::new(move |wire, question| {
            let mut reply = zone.respond(Scenario::Signed, wire, question)?;
            if question.name().to_ascii() == QUESTION && question.query_type() == RecordType::DS {
                reply.answers = ds.clone();
            }
            if matches!(case, Case::UnsupportedSignature)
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
                    input.algorithm = hickory_resolver::proto::dnssec::Algorithm::Unknown(18);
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
            Case::UnsupportedAlgorithm | Case::UnsupportedDigest => {
                assert_eq!(result.proof, Some("insecure"));
                assert_eq!(result.rcode, Some(0));
                assert_eq!(result.ad, Some(false));
                assert_eq!(result.ede, Some(0));
            }
            Case::MixedDs => {
                assert_eq!(result.proof, Some("secure"));
                assert_eq!(result.rcode, Some(0));
                assert_eq!(result.ad, Some(false));
                assert_eq!(result.ede, Some(0));
            }
            Case::UnsupportedSignature => {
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
