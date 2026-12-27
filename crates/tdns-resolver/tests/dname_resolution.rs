//! RFC 6672 section 5.3.4: authenticate a synthesized CNAME from its DNAME.
//! Case S05-VALIDATION-002/R8198-DNAME/descendant-redirection.
use std::{
    collections::HashMap,
    pin::Pin,
    sync::Arc,
    time::{Duration, SystemTime},
};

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
    op::{DnsRequest, DnsRequestOptions, DnsResponse, Message, OpCode, Query},
    rr::{
        DNSClass, LowerName, Name, RData, Record, RecordSet, RecordType,
        rdata::{A, CNAME},
    },
    serialize::binary::{BinDecoder, BinEncodable, Restrict},
};

fn name(value: &str) -> Name {
    Name::from_ascii(value).unwrap()
}

fn dname(owner: &str, target: &str) -> Record {
    // Use the independently specified wire type, including on the pre-fix
    // decoder which represented DNAME as opaque RDATA.
    let bytes = name(target).to_bytes().unwrap();
    let data = RData::read(
        &mut BinDecoder::new(&bytes),
        RecordType::DNAME,
        Restrict::new(bytes.len() as u16),
    )
    .unwrap();
    Record::from_rdata(name(owner), 30, data)
}

fn signed(records: Vec<Record>, signer: &DnssecSigner) -> Vec<Record> {
    let first = &records[0];
    let mut set = RecordSet::with_ttl(first.name.clone(), first.record_type(), first.ttl);
    for record in &records {
        set.insert(record.clone(), 0);
    }
    let signature = RRSIG::from_rrset(
        &set,
        DNSClass::IN,
        (SystemTime::now() - Duration::from_secs(60)).into(),
        signer,
    )
    .unwrap();
    let signature = Record::from_rdata(
        first.name.clone(),
        first.ttl,
        RData::DNSSEC(DNSSECRData::RRSIG(signature)),
    );
    let mut result = records;
    result.push(signature);
    result
}

#[derive(Clone)]
struct Peer(Arc<HashMap<(Name, RecordType), Message>>);

impl DnsHandle for Peer {
    type Runtime = TokioRuntimeProvider;
    type Response = Pin<Box<dyn Stream<Item = Result<DnsResponse, NetError>> + Send>>;

    fn send(&self, request: DnsRequest) -> Self::Response {
        let query = request.queries[0].clone();
        let response = self
            .0
            .get(&(query.name().clone(), query.query_type()))
            .map(|message| {
                let mut message = message.clone();
                message.metadata.id = request.metadata.id;
                message.add_query(query);
                DnsResponse::from_message(message).map_err(NetError::from)
            })
            .unwrap_or_else(|| Err(NetError::from("unexpected DNAME fixture query")));
        Box::pin(stream::once(std::future::ready(response)))
    }
}

async fn resolve(
    mutate: impl FnOnce(&mut Vec<Record>, &DnssecSigner),
) -> Result<DnsResponse, NetError> {
    resolve_message(|message, signer| mutate(&mut message.answers, signer)).await
}

async fn resolve_message(
    mutate: impl FnOnce(&mut Message, &DnssecSigner),
) -> Result<DnsResponse, NetError> {
    let zone = name("example.");
    let key = Ed25519SigningKey::from_pkcs8(&Ed25519SigningKey::generate_pkcs8().unwrap()).unwrap();
    let public = key.to_public_key().unwrap();
    let signer = DnssecSigner::new(
        DNSKEY::from_key(&public),
        Box::new(key),
        zone.clone(),
        Duration::from_secs(3600),
    );
    let mut anchors = TrustAnchors::empty();
    anchors.insert_with_name(&public, LowerName::from(&zone));
    let query = Query::query(name("leaf.redir.example."), RecordType::A);
    let mut dnskeys = Message::response(0, OpCode::Query);
    dnskeys.add_answers(signed(
        vec![Record::from_rdata(
            zone.clone(),
            60,
            RData::DNSSEC(DNSSECRData::DNSKEY(signer.to_dnskey())),
        )],
        &signer,
    ));
    let mut records = signed(vec![dname("redir.example.", "target.example.")], &signer);
    records.push(Record::from_rdata(
        query.name().clone(),
        300,
        RData::CNAME(CNAME(name("leaf.target.example."))),
    ));
    records.extend(signed(
        vec![Record::from_rdata(
            name("leaf.target.example."),
            60,
            RData::A(A([192, 0, 2, 48].into())),
        )],
        &signer,
    ));
    let mut response = Message::response(0, OpCode::Query);
    response.add_answers(records);
    mutate(&mut response, &signer);
    let peer = Peer(Arc::new(HashMap::from([
        ((zone, RecordType::DNSKEY), dnskeys),
        ((query.name().clone(), query.query_type()), response),
    ])));
    DnssecDnsHandle::with_trust_anchor(peer, Arc::new(anchors))
        .lookup(query, DnsRequestOptions::default())
        .first_answer()
        .await
}

#[tokio::test]
async fn s05_validation_002_signed_dname_authenticates_the_derived_unsigned_cname() {
    let response = resolve(|_, _| {}).await.unwrap();
    assert!(
        response
            .answers
            .iter()
            .filter(|record| matches!(record.record_type(), RecordType::DNAME | RecordType::A))
            .all(|record| record.proof == Proof::Secure),
        "the DNAME and terminal A are independently authenticated"
    );
    let alias = response
        .answers
        .iter()
        .find(|r| r.record_type() == RecordType::CNAME)
        .unwrap();
    assert_eq!(
        alias.proof,
        Proof::Secure,
        "RFC 6672 synthesized CNAME needs no signature"
    );
    assert!(alias.ttl <= 30, "derived alias must not outlive its DNAME");
    assert_eq!(
        response
            .answers
            .iter()
            .filter(|r| r.record_type() != RecordType::RRSIG)
            .count(),
        3
    );
    assert!(response.answers.iter().all(|r| r.proof == Proof::Secure));
    assert!(response.answers.iter().all(|r| {
        r.try_borrow::<RRSIG>()
            .is_none_or(|sig| sig.data().input().type_covered != RecordType::CNAME)
    }));
}

#[tokio::test]
async fn s05_validation_002_a_signed_dname_cannot_authenticate_a_wrong_alias() {
    for kind in [
        "wrong-target",
        "same-owner",
        "unsigned-dname",
        "duplicate-alias",
        "multiple-dname-targets",
        "overlong-substitution",
        "signed-bogus-cname",
    ] {
        let response = resolve(|records, signer| match kind {
            "wrong-target" => {
                records
                    .iter_mut()
                    .find(|r| r.record_type() == RecordType::CNAME)
                    .unwrap()
                    .data = RData::CNAME(CNAME(name("attacker.example.")))
            }
            "same-owner" => {
                records
                    .iter_mut()
                    .find(|r| r.record_type() == RecordType::CNAME)
                    .unwrap()
                    .name = name("redir.example.")
            }
            "unsigned-dname" => records.retain(|r| {
                r.try_borrow::<RRSIG>()
                    .is_none_or(|sig| sig.data().input().type_covered != RecordType::DNAME)
            }),
            "duplicate-alias" => records.push(Record::from_rdata(
                name("leaf.redir.example."),
                300,
                RData::CNAME(CNAME(name("attacker.example."))),
            )),
            "multiple-dname-targets" | "overlong-substitution" => {
                records.retain(|record| {
                    record.record_type() != RecordType::DNAME
                        && record
                            .try_borrow::<RRSIG>()
                            .is_none_or(|sig| sig.data().input().type_covered != RecordType::DNAME)
                });
                let targets = if kind == "multiple-dname-targets" {
                    vec![
                        dname("redir.example.", "target.example."),
                        dname("redir.example.", "other.example."),
                    ]
                } else {
                    let target = format!(
                        "{}.{}.{}.{}.",
                        "a".repeat(63),
                        "b".repeat(63),
                        "c".repeat(63),
                        "d".repeat(61)
                    );
                    vec![dname("redir.example.", &target)]
                };
                records.extend(signed(targets, signer));
            }
            "signed-bogus-cname" => {
                let index = records
                    .iter()
                    .position(|r| r.record_type() == RecordType::CNAME)
                    .unwrap();
                let mut alias = signed(vec![records.remove(index)], signer);
                let RData::DNSSEC(DNSSECRData::RRSIG(sig)) = &mut alias[1].data else {
                    unreachable!()
                };
                *sig = RRSIG::from_sig(sig.input().clone(), vec![0; 64]);
                records.extend(alias);
            }
            _ => unreachable!(),
        })
        .await;
        match response {
            Ok(response) => assert!(
                response
                    .answers
                    .iter()
                    .filter(|r| r.record_type() == RecordType::CNAME)
                    .all(|r| r.proof != Proof::Secure),
                "{kind}"
            ),
            Err(error) => assert!(
                matches!(
                    error,
                    NetError::Dns(DnsError::Nsec {
                        proof: Proof::Bogus,
                        ..
                    })
                ),
                "{kind}: {error}"
            ),
        }
    }
}

#[tokio::test]
async fn s05_validation_002_dname_alias_proof_preserves_zero_ttl_and_record_order_independence() {
    for reverse in [false, true] {
        let response = resolve(|records, _| {
            records
                .iter_mut()
                .find(|r| r.record_type() == RecordType::CNAME)
                .unwrap()
                .ttl = 0;
            if reverse {
                records.reverse();
            }
        })
        .await
        .unwrap();
        let alias = response
            .answers
            .iter()
            .find(|r| r.record_type() == RecordType::CNAME)
            .unwrap();
        assert_eq!((alias.proof, alias.ttl), (Proof::Secure, 0));
        assert!(response.answers.iter().all(|r| r.proof == Proof::Secure));
    }
}

#[tokio::test]
async fn s05_validation_002_mixed_case_dname_target_uses_canonical_signature_data() {
    let response = resolve(|records, signer| {
        records.retain(|record| {
            record.record_type() != RecordType::DNAME
                && record
                    .try_borrow::<RRSIG>()
                    .is_none_or(|sig| sig.data().input().type_covered != RecordType::DNAME)
        });
        records.extend(signed(
            vec![dname("redir.example.", "TaRgEt.ExAmPlE.")],
            signer,
        ));
    })
    .await
    .unwrap();
    assert!(response.answers.iter().all(|r| r.proof == Proof::Secure));
}

#[tokio::test]
async fn s05_validation_002_dname_does_not_authenticate_tampered_terminal_data() {
    let response = resolve(|records, _| {
        records
            .iter_mut()
            .find(|r| r.record_type() == RecordType::A)
            .unwrap()
            .data = RData::A(A([192, 0, 2, 49].into()));
    })
    .await
    .unwrap();
    let terminal = response
        .answers
        .iter()
        .find(|r| r.record_type() == RecordType::A)
        .unwrap();
    assert_eq!(terminal.proof, Proof::Bogus);
}

#[tokio::test]
async fn s05_validation_002_a_dname_outside_the_answer_cannot_authorize_an_alias() {
    for authority in [false, true] {
        let response = resolve_message(|message, _| {
            let (dnames, answers): (Vec<_>, Vec<_>) = std::mem::take(&mut message.answers)
                .into_iter()
                .partition(|record| {
                    record.record_type() == RecordType::DNAME
                        || record
                            .try_borrow::<RRSIG>()
                            .is_some_and(|sig| sig.data().input().type_covered == RecordType::DNAME)
                });
            message.answers = answers;
            if authority {
                message.add_authorities(dnames);
            } else {
                message.add_additionals(dnames);
            }
        })
        .await
        .unwrap();
        assert!(
            response
                .answers
                .iter()
                .filter(|r| r.record_type() == RecordType::CNAME)
                .all(|r| r.proof == Proof::Bogus)
        );
    }
}
