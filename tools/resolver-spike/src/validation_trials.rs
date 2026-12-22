use std::io;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::{
    dnssec::{
        Algorithm, DigestType, DnssecSigner, Proof, PublicKeyBuf, SigningKey, TBS, TrustAnchors,
        crypto::{EcdsaSigningKey, Ed25519SigningKey},
        rdata::{DNSKEY, DNSSECRData, DS, NSEC, RRSIG},
    },
    op::{Edns, Message, Query, ResponseCode},
    rr::{
        DNSClass, LowerName, Name, RData, Record, RecordSet, RecordType,
        rdata::{
            A, NS, SOA,
            opt::{EdnsCode, EdnsOption},
        },
    },
};
use serde::Serialize;
use time::OffsetDateTime;

use crate::adapter::Adapter;
use crate::encrypted_peer::{self, HOST, Responder, Trace, Transport};
use crate::encrypted_trials::Fixture;
use crate::{FIRST_ANSWER, QUESTION, require};

pub mod client;
pub mod forwarded;
pub mod iterative;
mod mtl;
#[cfg(test)]
mod pq;
pub mod reference_peer;
pub mod sharing;

const PARENT: &str = "example.com.";
const TTL: u32 = 60;
const EDE: u16 = 15;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Scenario {
    Signed,
    AlteredSignature,
    WrongDelegationKey,
    InsecureDelegation,
}

struct SignedZone {
    parent_key: Vec<Record>,
    child_key: Vec<Record>,
    ds: Vec<Record>,
    wrong_ds: Vec<Record>,
    insecure: Vec<Record>,
    leaf: Vec<Record>,
    altered_leaf: Vec<Record>,
    ns: Record,
    anchor: Arc<TrustAnchors>,
}

impl SignedZone {
    fn new() -> io::Result<Self> {
        let parent = zone_signer(PARENT)?;
        let child = zone_signer(QUESTION)?;
        Self::with_keys(&parent, &child, FIRST_ANSWER)
    }

    fn with_keys(
        parent: &DnssecSigner,
        child: &DnssecSigner,
        address: Ipv4Addr,
    ) -> io::Result<Self> {
        let unrelated = zone_signer(QUESTION)?;
        let now = OffsetDateTime::now_utc();
        let inception = now - Duration::from_secs(60);
        let mut anchor = TrustAnchors::empty();
        anchor.insert_with_name(
            &parent.key().to_public_key().map_err(io::Error::other)?,
            LowerName::from(parent.signer_name()),
        );
        let parent_key = signed(
            parent,
            parent.signer_name(),
            RData::DNSSEC(DNSSECRData::DNSKEY(parent.to_dnskey())),
            inception,
        )?;
        let child_key = signed(
            child,
            child.signer_name(),
            RData::DNSSEC(DNSSECRData::DNSKEY(child.to_dnskey())),
            inception,
        )?;
        let ds = delegation(parent, child, inception)?;
        let wrong_ds = delegation(parent, &unrelated, inception)?;
        let leaf = signed(child, child.signer_name(), RData::A(A(address)), inception)?;
        let mut altered_leaf = leaf.clone();
        alter_signature(&mut altered_leaf)?;

        let mail = Name::from_ascii("hostmaster.example.com.").unwrap();
        let server = Name::from_ascii("ns.example.com.").unwrap();
        let mut insecure = signed(
            parent,
            parent.signer_name(),
            RData::SOA(SOA::new(server.clone(), mail, 1, 60, 60, 600, TTL)),
            inception,
        )?;
        insecure.extend(signed(
            parent,
            child.signer_name(),
            RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                Name::from_ascii("later.example.com.").unwrap(),
                [RecordType::NS, RecordType::RRSIG, RecordType::NSEC],
            ))),
            inception,
        )?);
        let ns = Record::from_rdata(child.signer_name().clone(), TTL, RData::NS(NS(server)));
        Ok(Self {
            parent_key,
            child_key,
            ds,
            wrong_ds,
            insecure,
            leaf,
            altered_leaf,
            ns,
            anchor: Arc::new(anchor),
        })
    }

    fn responder(self: &Arc<Self>, scenario: Scenario) -> Responder {
        let zone = Arc::clone(self);
        Arc::new(move |wire, question| zone.respond(scenario, wire, question))
    }

    fn respond(&self, scenario: Scenario, wire: &Message, question: &Query) -> io::Result<Message> {
        let mut reply = encrypted_peer::response(wire, question);
        let dnssec_ok = wire
            .edns
            .as_ref()
            .is_some_and(|edns| edns.flags().dnssec_ok);
        match (question.name().to_ascii().as_str(), question.query_type()) {
            (QUESTION, RecordType::A) => {
                let records = match (scenario, dnssec_ok) {
                    (Scenario::InsecureDelegation, _) | (_, false) => &self.leaf[..1],
                    (Scenario::AlteredSignature, _) => &self.altered_leaf,
                    _ => &self.leaf,
                };
                reply.add_answers(records.iter().cloned());
                if wire.edns.is_some() {
                    let mut edns = Edns::new();
                    edns.options_mut()
                        .insert(EdnsOption::Unknown(EDE, vec![0, 0]));
                    reply.set_edns(edns);
                }
            }
            (QUESTION, RecordType::DNSKEY) => {
                reply.add_answers(self.child_key.iter().cloned());
            }
            (PARENT, RecordType::DNSKEY) => {
                reply.add_answers(self.parent_key.iter().cloned());
            }
            (QUESTION, RecordType::DS) if scenario == Scenario::InsecureDelegation => {
                reply.add_authorities(self.insecure.iter().cloned());
            }
            (QUESTION, RecordType::DS) => {
                let ds = if scenario == Scenario::WrongDelegationKey {
                    &self.wrong_ds
                } else {
                    &self.ds
                };
                reply.add_answers(ds.iter().cloned());
            }
            (QUESTION, RecordType::NS) => {
                reply.add_answer(self.ns.clone());
            }
            _ => {
                return Err(io::Error::other(format!(
                    "DNSSEC fixture has no response for {question}"
                )));
            }
        }
        Ok(reply)
    }
}

fn zone_signer(name: &str) -> io::Result<DnssecSigner> {
    zone_signer_with_algorithm(name, Algorithm::ED25519)
}

fn zone_signer_with_algorithm(name: &str, algorithm: Algorithm) -> io::Result<DnssecSigner> {
    let (key, public): (Box<dyn SigningKey>, _) = match algorithm {
        Algorithm::ED25519 => {
            let der = Ed25519SigningKey::generate_pkcs8().map_err(io::Error::other)?;
            let key = Ed25519SigningKey::from_pkcs8(&der).map_err(io::Error::other)?;
            let public = key.to_public_key().map_err(io::Error::other)?;
            (Box::new(key), public)
        }
        Algorithm::ECDSAP384SHA384 => {
            let der = EcdsaSigningKey::generate_pkcs8(algorithm).map_err(io::Error::other)?;
            let key = EcdsaSigningKey::from_pkcs8(&der, algorithm).map_err(io::Error::other)?;
            let public = key.to_public_key().map_err(io::Error::other)?;
            (Box::new(key), public)
        }
        Algorithm::MLDSA44 | Algorithm::MTLMLDSA44 => {
            use ml_dsa::{Keypair, MlDsa44, Seed, SigningKey as MlSigningKey};

            let seed_byte = name
                .bytes()
                .fold(0x5du8, |seed, byte| seed.rotate_left(1) ^ byte);
            let private = MlSigningKey::<MlDsa44>::from_seed(&Seed::from([seed_byte; 32]));
            let public = PublicKeyBuf::new(private.verifying_key().encode().to_vec(), algorithm);
            (Box::new(MlDsa44TestKey(private, algorithm)), public)
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsupported test signer",
            ));
        }
    };
    Ok(DnssecSigner::new(
        DNSKEY::from_key(&public),
        key,
        Name::from_ascii(name).unwrap(),
        Duration::from_secs(3600),
    ))
}

struct MlDsa44TestKey(ml_dsa::SigningKey<ml_dsa::MlDsa44>, Algorithm);

impl SigningKey for MlDsa44TestKey {
    fn sign(&self, tbs: &TBS) -> hickory_resolver::proto::dnssec::DnsSecResult<Vec<u8>> {
        use ml_dsa::signature::Signer as _;

        if self.1 == Algorithm::MTLMLDSA44 {
            return Ok(mtl::full_signature(&self.0, tbs.as_ref()));
        }
        Ok(self.0.sign(tbs.as_ref()).encode().to_vec())
    }

    fn to_public_key(&self) -> hickory_resolver::proto::dnssec::DnsSecResult<PublicKeyBuf> {
        use ml_dsa::Keypair as _;

        Ok(PublicKeyBuf::new(
            self.0.verifying_key().encode().to_vec(),
            self.1,
        ))
    }

    fn algorithm(&self) -> Algorithm {
        self.1
    }
}

fn delegation(
    parent: &DnssecSigner,
    child: &DnssecSigner,
    inception: OffsetDateTime,
) -> io::Result<Vec<Record>> {
    let public_key = child.key().to_public_key().map_err(io::Error::other)?;
    let ds = DS::from_key(&public_key, child.signer_name(), DigestType::SHA256)
        .map_err(io::Error::other)?;
    signed(
        parent,
        child.signer_name(),
        RData::DNSSEC(DNSSECRData::DS(ds)),
        inception,
    )
}

fn signed(
    signer: &DnssecSigner,
    owner: &Name,
    data: RData,
    inception: OffsetDateTime,
) -> io::Result<Vec<Record>> {
    signed_with_ttl(signer, owner, data, inception, TTL)
}

fn signed_with_ttl(
    signer: &DnssecSigner,
    owner: &Name,
    data: RData,
    inception: OffsetDateTime,
    ttl: u32,
) -> io::Result<Vec<Record>> {
    let record = Record::from_rdata(owner.clone(), ttl, data);
    let mut rrset = RecordSet::with_ttl(owner.clone(), record.record_type(), ttl);
    rrset.insert(record.clone(), 0);
    let signature =
        RRSIG::from_rrset(&rrset, DNSClass::IN, inception, signer).map_err(io::Error::other)?;
    Ok(vec![
        record,
        Record::from_rdata(
            owner.clone(),
            ttl,
            RData::DNSSEC(DNSSECRData::RRSIG(signature)),
        ),
    ])
}

fn signed_rrset(
    owner: &Name,
    kind: RecordType,
    data: impl IntoIterator<Item = RData>,
    signers: &[&DnssecSigner],
) -> io::Result<Vec<Record>> {
    signed_rrset_with_ttl(owner, kind, data, signers, TTL)
}

fn signed_rrset_with_ttl(
    owner: &Name,
    kind: RecordType,
    data: impl IntoIterator<Item = RData>,
    signers: &[&DnssecSigner],
    ttl: u32,
) -> io::Result<Vec<Record>> {
    let mut rrset = RecordSet::with_ttl(owner.clone(), kind, ttl);
    let mut records = Vec::new();
    for data in data {
        let record = Record::from_rdata(owner.clone(), ttl, data);
        if record.record_type() != kind {
            return Err(io::Error::other("mixed RRset types in signed fixture"));
        }
        rrset.insert(record.clone(), 0);
        records.push(record);
    }
    let inception = OffsetDateTime::now_utc() - Duration::from_secs(60);
    for signer in signers {
        let signature =
            RRSIG::from_rrset(&rrset, DNSClass::IN, inception, signer).map_err(io::Error::other)?;
        records.push(Record::from_rdata(
            owner.clone(),
            ttl,
            RData::DNSSEC(DNSSECRData::RRSIG(signature)),
        ));
    }
    Ok(records)
}

fn corrupt_signature(records: &mut [Record], algorithm: Algorithm) -> io::Result<()> {
    let signature = records
        .iter_mut()
        .filter_map(|record| match &mut record.data {
            RData::DNSSEC(DNSSECRData::RRSIG(signature)) => Some(signature),
            _ => None,
        })
        .find(|signature| signature.input().algorithm == algorithm)
        .ok_or_else(|| io::Error::other("dual RRset signature missing"))?;
    let mut bytes = signature.sig().to_vec();
    bytes[0] ^= 1;
    *signature = RRSIG::from_sig(signature.input().clone(), bytes);
    Ok(())
}

fn alter_signature(records: &mut [Record]) -> io::Result<()> {
    let Some(Record {
        data: RData::DNSSEC(DNSSECRData::RRSIG(signature)),
        ..
    }) = records.last_mut()
    else {
        return Err(io::Error::other("signed RRset has no RRSIG"));
    };
    let mut bytes = signature.sig().to_vec();
    bytes[0] ^= 1;
    *signature = RRSIG::from_sig(signature.input().clone(), bytes);
    Ok(())
}

#[derive(Serialize)]
pub struct Report {
    case: &'static str,
    trials: Vec<Trial>,
}

#[derive(Serialize)]
struct Trial {
    transport: Transport,
    scenario: Scenario,
    raw_control: Outcome,
    raw_without_edns: Outcome,
    modes: Vec<Mode>,
    bypass_after_validation: Outcome,
    bypass_after_validation_requests: usize,
}

#[derive(Serialize)]
struct Mode {
    validation: bool,
    cold: Outcome,
    warm: Outcome,
    cold_requests: Vec<ObservedQuestion>,
    warm_requests: Vec<ObservedQuestion>,
}

#[derive(Serialize)]
struct ObservedQuestion {
    name: String,
    record_type: String,
    dnssec_ok: bool,
    edns: bool,
}

#[derive(PartialEq, Eq, Debug, Serialize)]
struct Outcome {
    address: Option<Ipv4Addr>,
    proof: Option<&'static str>,
    rcode: Option<u16>,
    ad: Option<bool>,
    ede: Option<u16>,
    signatures: usize,
    validation_error: Option<&'static str>,
}

pub async fn run() -> io::Result<Report> {
    let fixture = Fixture::new().await?;
    let zone = Arc::new(SignedZone::new()?);
    let mut trials = Vec::new();
    for transport in [Transport::Dot, Transport::Doh2] {
        for scenario in [
            Scenario::Signed,
            Scenario::AlteredSignature,
            Scenario::WrongDelegationKey,
            Scenario::InsecureDelegation,
        ] {
            trials.push(
                trial(&fixture, &zone, transport, scenario)
                    .await
                    .map_err(|error| {
                        io::Error::other(format!("{transport:?} {scenario:?}: {error}"))
                    })?,
            );
        }
    }
    Ok(Report {
        case: "S05-FORWARD-002",
        trials,
    })
}

fn query() -> Query {
    Query::query(Name::from_ascii(QUESTION).unwrap(), RecordType::A)
}

async fn trial(
    fixture: &Fixture,
    zone: &Arc<SignedZone>,
    transport: Transport,
    scenario: Scenario,
) -> io::Result<Trial> {
    let mut mock = fixture.mock(transport, HOST, true)?;
    let ((control, plain), trace) = fixture
        .observe_with(transport, zone.responder(scenario), async {
            let control = mock.exchange(query(), Some(true)).await?;
            let plain = mock.exchange(query(), None).await?;
            Ok((read_reply(control)?, read_reply(plain)?))
        })
        .await?;
    require(
        control.address == Some(FIRST_ANSWER)
            && control.proof == Some("indeterminate")
            && control.ad == Some(false)
            && control.ede == Some(0)
            && control.signatures == usize::from(scenario != Scenario::InsecureDelegation)
            && plain.address == control.address
            && plain.ad == Some(false)
            && plain.ede.is_none()
            && plain.signatures == 0,
        "raw mock did not return the signed fixture's unvalidated wire answer",
    )?;
    let observed = queries(fixture, transport, trace)?;
    require(
        observed.len() == 2
            && observed[0].edns
            && observed[0].dnssec_ok
            && !observed[1].edns
            && !observed[1].dnssec_ok,
        "raw mock queries did not vary EDNS as requested",
    )?;

    let bypass = fixture
        .forwarder(transport, HOST, true)?
        .build()
        .map_err(io::Error::other)?;
    let validator = fixture
        .forwarder(transport, HOST, true)?
        .with_trust_anchor(Arc::clone(&zone.anchor))
        .build()
        .map_err(io::Error::other)?;
    let bypass = Adapter::HickoryForward(Box::new(bypass));
    let validator = Adapter::HickoryForward(Box::new(validator));
    let mut modes = Vec::new();
    for (validation, adapter) in [(false, &bypass), (true, &validator)] {
        let (cold, cold_observations) = lookup(fixture, zone, transport, scenario, adapter).await?;
        let (warm, warm_observations) = lookup(fixture, zone, transport, scenario, adapter).await?;
        let cold_requests = queries(fixture, transport, cold_observations)?;
        let warm_requests = queries(fixture, transport, warm_observations)?;
        require(
            cold_requests
                .iter()
                .any(|entry| entry.record_type == "A" && entry.dnssec_ok == validation),
            "cold query did not show the expected upstream DO flag",
        )?;
        let expected = match (validation, scenario) {
            (false, _) => Some("indeterminate"),
            (true, Scenario::Signed) => Some("secure"),
            (true, Scenario::InsecureDelegation) => Some("insecure"),
            (true, _) => None,
        };
        for observed in [&cold, &warm] {
            if observed.proof != expected || observed.address != expected.map(|_| FIRST_ANSWER) {
                return Err(io::Error::other(format!(
                    "validation {validation} expected {expected:?}, observed {observed:?}"
                )));
            }
        }
        require(
            warm_requests.is_empty() == expected.is_some(),
            "unexpected repeat upstream activity after validation",
        )?;
        if validation {
            require(
                cold_requests
                    .iter()
                    .any(|entry| entry.record_type == "DS" && entry.name == QUESTION),
                "the validation run did not query the child delegation",
            )?;
        } else {
            require(
                cold_requests.len() == 1,
                "validation-disabled lookup fetched DNSSEC records",
            )?;
        }
        modes.push(Mode {
            validation,
            cold,
            warm,
            cold_requests,
            warm_requests,
        });
    }
    let (bypass_again, trace) = lookup(fixture, zone, transport, scenario, &bypass).await?;
    require(
        bypass_again == modes[0].warm && queries(fixture, transport, trace)?.is_empty(),
        "validation changed the concurrent bypass cache",
    )?;
    Ok(Trial {
        transport,
        scenario,
        raw_control: control,
        raw_without_edns: plain,
        modes,
        bypass_after_validation: bypass_again,
        bypass_after_validation_requests: 0,
    })
}

async fn lookup(
    fixture: &Fixture,
    zone: &Arc<SignedZone>,
    transport: Transport,
    scenario: Scenario,
    adapter: &Adapter,
) -> io::Result<(Outcome, Trace)> {
    fixture
        .observe_with(transport, zone.responder(scenario), async {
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
}

fn queries(
    fixture: &Fixture,
    transport: Transport,
    trace: Trace,
) -> io::Result<Vec<ObservedQuestion>> {
    require(
        trace.handshake_failures.is_empty()
            && trace.queries.iter().all(|row| {
                row.source == fixture.route.source
                    && row.listener == fixture.address
                    && row.transport == transport
            }),
        "DNSSEC request was not observed on the fixed encrypted route",
    )?;
    Ok(trace
        .queries
        .into_iter()
        .map(|row| ObservedQuestion {
            name: row.question,
            record_type: row.query_type.to_string(),
            dnssec_ok: row.dnssec_ok,
            edns: row.edns,
        })
        .collect())
}

fn read_reply(reply: Message) -> io::Result<Outcome> {
    require(
        reply.metadata.response_code == ResponseCode::NoError,
        "unexpected signed fixture RCODE",
    )?;
    let (address, proof) = reply
        .answers
        .iter()
        .find_map(|record| match record.data {
            RData::A(address) => Some((address.0, record.proof)),
            _ => None,
        })
        .ok_or_else(|| io::Error::other("validation response has no A RRset"))?;
    let ede = match reply
        .edns
        .as_ref()
        .and_then(|edns| edns.options().get(EdnsCode::Unknown(EDE)))
    {
        Some(EdnsOption::Unknown(EDE, bytes)) if bytes.len() == 2 => {
            Some(u16::from_be_bytes([bytes[0], bytes[1]]))
        }
        None => None,
        _ => return Err(io::Error::other("unexpected validation EDE encoding")),
    };
    let proof = match proof {
        Proof::Secure => "secure",
        Proof::Insecure => "insecure",
        Proof::Bogus => "bogus",
        Proof::Indeterminate => "indeterminate",
    };
    Ok(Outcome {
        address: Some(address),
        proof: Some(proof),
        rcode: Some(reply.metadata.response_code.into()),
        ad: Some(reply.metadata.authentic_data),
        ede,
        signatures: reply
            .answers
            .iter()
            .filter(|record| record.record_type() == RecordType::RRSIG)
            .count(),
        validation_error: None,
    })
}
