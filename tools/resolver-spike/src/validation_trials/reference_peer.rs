use std::fmt::Write as _;
use std::io::{self, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::{
    Algorithm, DNSClass, DNSSECRData, DS, DigestType, DnssecSigner, Message, NS, Name,
    OffsetDateTime, PARENT, RData, RRSIG, Record, RecordSet, RecordType, Scenario, SignedZone,
    alter_signature, corrupt_signature, delegation, encrypted_peer, signed, signed_rrset,
    signed_with_ttl, zone_signer,
};
use crate::QUESTION;
use hickory_resolver::proto::dnssec::Verifier;
use hickory_resolver::proto::op::{Edns, ResponseCode};
use hickory_resolver::proto::rr::rdata::opt::{ClientSubnet, EdnsCode, EdnsOption};
use hickory_resolver::proto::rr::rdata::{A, AAAA};

pub(crate) const SHORT_SIGNATURE_LIFETIME: Duration = Duration::from_secs(10);
const DENIED_NAME: &str = "absent.lab.example.com.";

fn dnssec_test_algorithm(workload: &str) -> Option<u8> {
    let value = workload.rsplit('_').next()?.parse().ok()?;
    (16..=19).contains(&value).then_some(value)
}

fn dnssec_test_ds(
    parent: &DnssecSigner,
    existing: &[Record],
    unsupported_algorithm: u8,
    mixed: bool,
    inception: OffsetDateTime,
) -> io::Result<Vec<Record>> {
    use hickory_resolver::proto::dnssec::Algorithm;

    let Some(Record {
        data: RData::DNSSEC(DNSSECRData::DS(valid)),
        ..
    }) = existing.first()
    else {
        return Err(io::Error::other("algorithm test DS RRset is empty"));
    };
    let unknown = DS::new(
        valid.key_tag(),
        Algorithm::Unknown(unsupported_algorithm),
        valid.digest_type(),
        valid.digest().to_vec(),
    );
    let owner = existing[0].name.clone();
    let mut rrset = RecordSet::with_ttl(owner.clone(), RecordType::DS, 60);
    let mut records = Vec::with_capacity(if mixed { 3 } else { 2 });
    let ds_values = if mixed {
        vec![valid.clone(), unknown]
    } else {
        vec![unknown]
    };
    for ds in ds_values {
        let record = Record::from_rdata(owner.clone(), 60, RData::DNSSEC(DNSSECRData::DS(ds)));
        rrset.insert(record.clone(), 0);
        records.push(record);
    }
    let signature =
        RRSIG::from_rrset(&rrset, DNSClass::IN, inception, parent).map_err(io::Error::other)?;
    records.push(Record::from_rdata(
        owner,
        60,
        RData::DNSSEC(DNSSECRData::RRSIG(signature)),
    ));
    Ok(records)
}

#[cfg(test)]
mod canonical_order_tests {
    use super::{DENIED_NAME, Name};

    #[test]
    fn pinned_hickory_orders_the_negative_proof_names_canonically() {
        // RFC 4034 6.1 orders rootward labels first and folds ASCII case.
        let names = [
            "lab.example.com.",
            "*.lab.example.com.",
            DENIED_NAME,
            "ns.lab.example.com.",
            "z.lab.example.com.",
        ];
        let parsed: Vec<_> = names
            .iter()
            .map(|name| Name::from_ascii(name).unwrap())
            .collect();
        let mut sorted = parsed.clone();
        sorted.sort();
        assert_eq!(parsed, sorted);
        assert_eq!(Name::from_ascii("Z.LAB.EXAMPLE.COM.").unwrap(), parsed[4]);
    }
}

pub(crate) enum PeerMode {
    ReferenceCapture,
    Encrypted(encrypted_peer::Transport),
    Forwarded,
    Paired(std::sync::Arc<tokio::sync::Barrier>),
    Iterative,
    Delegated,
    OriginalIterative,
    ClientIterative,
}

#[derive(Debug)]
struct NamedCertificate(std::sync::Arc<rustls::sign::CertifiedKey>);

impl rustls::server::ResolvesServerCert for NamedCertificate {
    fn resolve(
        &self,
        hello: rustls::server::ClientHello<'_>,
    ) -> Option<std::sync::Arc<rustls::sign::CertifiedKey>> {
        (hello.server_name() == Some(encrypted_peer::HOST)).then(|| self.0.clone())
    }
}

const ORIGINAL_CHILDREN: [Ipv4Addr; 3] = [
    Ipv4Addr::new(192, 0, 2, 13),
    Ipv4Addr::new(192, 0, 2, 14),
    Ipv4Addr::new(192, 0, 2, 15),
];

pub(super) const CHILDREN: [Ipv4Addr; 3] = [
    Ipv4Addr::new(127, 0, 0, 13),
    Ipv4Addr::new(127, 0, 0, 14),
    Ipv4Addr::new(127, 0, 0, 15),
];

async fn receive<'a>(
    root: &'a tokio::net::UdpSocket,
    children: Option<&'a [tokio::net::UdpSocket; 3]>,
    buffer: &mut [u8],
) -> io::Result<(&'a tokio::net::UdpSocket, usize, SocketAddr)> {
    let Some([com, parent, leaf]) = children else {
        let (size, from) = root.recv_from(buffer).await?;
        return Ok((root, size, from));
    };
    loop {
        let socket = tokio::select! {
            ready = root.readable() => { ready?; root }
            ready = com.readable() => { ready?; com }
            ready = parent.readable() => { ready?; parent }
            ready = leaf.readable() => { ready?; leaf }
        };
        match socket.try_recv_from(buffer) {
            Ok((size, from)) => return Ok((socket, size, from)),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            Err(error) => return Err(error),
        }
    }
}

/// Reference-only authoritative tree in a network namespace with no non-loopback interfaces.
pub async fn serve_iterative(workload: &str, anchor: &Path) -> io::Result<()> {
    serve_at(
        workload,
        SocketAddr::from((Ipv4Addr::new(192, 0, 2, 12), 53)),
        PeerMode::OriginalIterative,
        None,
        |root| write_anchor(root, anchor),
        |observation| {
            let mut output = io::stdout().lock();
            serde_json::to_writer(&mut output, &observation)?;
            writeln!(output)?;
            output.flush()
        },
    )
    .await
}

pub async fn daemon_peer(mode: &str, workload: &str, folder: &str) -> io::Result<()> {
    use hickory_resolver::proto::dnssec::PublicKey;

    let dir = Path::new(folder);
    let ipv4 = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 12));
    let (ip, port, mode) = match mode {
        "iterative" => (ipv4, 53, PeerMode::ClientIterative),
        "validation" => (ipv4, 8854, PeerMode::Forwarded),
        "tls" => (
            ipv4,
            8854,
            PeerMode::Encrypted(encrypted_peer::Transport::Dot),
        ),
        "https" | "https6" => {
            let ip = if mode == "https6" {
                IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
            } else {
                ipv4
            };
            (
                ip,
                8854,
                PeerMode::Encrypted(encrypted_peer::Transport::Doh2),
            )
        }
        _ => return Err(io::Error::other("unknown peer topology")),
    };
    serve_at(
        workload,
        SocketAddr::new(ip, port),
        mode,
        Some(dir),
        |root| {
            let public = root.key().to_public_key().map_err(io::Error::other)?;
            write_anchor(root, &dir.join("root-anchors.xml"))?;
            std::fs::write(dir.join("key.tmp"), public.public_bytes())?;
            std::fs::rename(dir.join("key.tmp"), dir.join("key"))
        },
        |entry| {
            let mut output = io::stdout().lock();
            serde_json::to_writer(&mut output, &entry)?;
            writeln!(output)?;
            output.flush()
        },
    )
    .await
}

pub async fn serve(workload: &str, anchor: &Path, coordination: Option<&Path>) -> io::Result<()> {
    serve_with(
        workload,
        coordination,
        |root| write_anchor(root, anchor),
        |observation| {
            let mut output = io::stdout().lock();
            serde_json::to_writer(&mut output, &observation)?;
            writeln!(output)?;
            output.flush()
        },
    )
    .await
}

#[derive(Clone, Serialize)]
pub(crate) struct PeerQuery {
    // Verified before comparing the two topologies with the original single-peer report.
    #[serde(skip)]
    pub receiver: IpAddr,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listener: Option<SocketAddr>,
    pub cd: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ecs: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ecs_request: Option<EcsFields>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ecs_response: Option<EcsFields>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unknown_edns: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<u16>,
    #[serde(rename = "do")]
    pub dnssec_ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub leaf: Option<&'static str>,
    pub name: String,
    pub rd: bool,
    pub source: IpAddr,
    #[serde(rename = "type")]
    pub kind: u16,
}

#[derive(Clone, Serialize)]
pub(crate) struct EcsFields {
    address: IpAddr,
    source: u8,
    scope: u8,
}

impl From<ClientSubnet> for EcsFields {
    fn from(value: ClientSubnet) -> Self {
        Self {
            address: value.addr(),
            source: value.source_prefix(),
            scope: value.scope_prefix(),
        }
    }
}

fn one_ecs(message: &Message) -> io::Result<Option<ClientSubnet>> {
    let options = message
        .edns
        .as_ref()
        .map(|edns| edns.options().get_all(EdnsCode::Subnet))
        .unwrap_or_default();
    match options.as_slice() {
        [] => Ok(None),
        [EdnsOption::Subnet(subnet)] => Ok(Some(*subnet)),
        _ => Err(io::Error::other(
            "reference peer expected at most one ECS option",
        )),
    }
}

fn packet_hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for octet in bytes {
        write!(&mut text, "{octet:02x}").expect("writing to String cannot fail");
    }
    text
}

pub(crate) async fn serve_with(
    workload: &str,
    coordination: Option<&Path>,
    ready: impl FnOnce(&DnssecSigner) -> io::Result<()>,
    observe: impl FnMut(PeerQuery) -> io::Result<()>,
) -> io::Result<()> {
    serve_at(
        workload,
        SocketAddr::from((Ipv4Addr::new(127, 0, 0, 12), 8854)),
        PeerMode::ReferenceCapture,
        coordination,
        ready,
        observe,
    )
    .await
}

pub(crate) async fn serve_at(
    workload: &str,
    address: SocketAddr,
    mode: PeerMode,
    coordination: Option<&Path>,
    ready: impl FnOnce(&DnssecSigner) -> io::Result<()>,
    mut observe: impl FnMut(PeerQuery) -> io::Result<()>,
) -> io::Result<()> {
    let client_tree = matches!(
        mode,
        PeerMode::OriginalIterative | PeerMode::ClientIterative
    );
    let iterative = client_tree || matches!(mode, PeerMode::Iterative | PeerMode::Delegated);
    let child_peers = if matches!(mode, PeerMode::OriginalIterative) {
        ORIGINAL_CHILDREN
    } else {
        CHILDREN
    };
    let stale = matches!(
        workload,
        "stale_valid"
            | "stale_bogus_early"
            | "stale_bogus_late"
            | "stale_signature_expiry"
            | "stale_aaaa_valid"
            | "stale_aaaa_bogus_early"
            | "stale_aaaa_bogus_late"
    );
    let scenario = match workload {
        "signed"
        | "signed_ecs"
        | "signed_second"
        | "signed_dual_signature"
        | "signed_edns_option"
        | "unsolicited_ecs"
        | "mixed"
        | "mixed_bogus"
        | "nodata"
        | "bad_denial"
        | "wrong_nodata_bitmap"
        | "nxdomain"
        | "bad_nxdomain"
        | "wrong_nxdomain_interval"
        | "stale_valid"
        | "stale_bogus_early"
        | "stale_bogus_late"
        | "stale_signature_expiry"
        | "stale_aaaa_valid"
        | "stale_aaaa_bogus_early"
        | "stale_aaaa_bogus_late"
        | "dnssec_algorithm_14"
        | "dnssec_algorithm_14_expired_dnskey"
        | "dnssec_algorithm_15"
        | "dnssec_algorithm_15_expired_dnskey"
        | "dnssec_algorithm_18"
        | "dnssec_algorithm_19"
        | "dnssec_algorithm_18_invalid"
        | "dnssec_algorithm_19_invalid"
        | "dnssec_algorithm_18_expired_rrsig"
        | "dnssec_algorithm_19_expired_rrsig"
        | "dnssec_algorithm_18_expired_dnskey"
        | "dnssec_algorithm_19_expired_dnskey"
        | "dnssec_algorithm_18_bad_dnskey_rrsig"
        | "dnssec_algorithm_19_bad_dnskey_rrsig"
        | "dnssec_algorithm_18_missing_dnskey_rrsig"
        | "dnssec_algorithm_19_missing_dnskey_rrsig"
        | "dnssec_algorithm_18_nodata"
        | "dnssec_algorithm_19_nodata"
        | "dnssec_algorithm_18_bad_denial"
        | "dnssec_algorithm_19_bad_denial"
        | "dnssec_algorithm_18_nxdomain"
        | "dnssec_algorithm_19_nxdomain"
        | "dnssec_algorithm_18_bad_nxdomain"
        | "dnssec_algorithm_19_bad_nxdomain"
        | "dnssec_dual_valid"
        | "dnssec_dual_classical_leaf_bad"
        | "dnssec_dual_pq_leaf_bad"
        | "dnssec_dual_both_leaf_bad"
        | "dnssec_dual_pq_only_valid"
        | "dnssec_dual_pq_only_bad_dnskey"
        | "dnssec_unsupported_ds_16"
        | "dnssec_unsupported_ds_17"
        | "dnssec_unsupported_ds_18"
        | "dnssec_unsupported_ds_19"
        | "dnssec_mixed_ds_16"
        | "dnssec_mixed_ds_17"
        | "dnssec_mixed_ds_18"
        | "dnssec_mixed_ds_19"
        | "dnssec_unsupported_rrsig_16"
        | "dnssec_unsupported_rrsig_17"
        | "dnssec_unsupported_rrsig_18"
        | "dnssec_unsupported_rrsig_19" => Scenario::Signed,
        "altered_signature" | "altered_signature_ecs" => Scenario::AlteredSignature,
        "wrong_delegation_key" => Scenario::WrongDelegationKey,
        "insecure_delegation" => Scenario::InsecureDelegation,
        _ => return Err(io::Error::other("unknown reference scenario")),
    };
    let root = zone_signer(".")?;
    let com = zone_signer("com.")?;
    let parent = zone_signer(PARENT)?;
    let child = if matches!(workload, "mixed" | "mixed_bogus") {
        use hickory_resolver::proto::dnssec::{
            Algorithm, SigningKey, crypto::EcdsaSigningKey, rdata::DNSKEY,
        };
        let algorithm = Algorithm::ECDSAP256SHA256;
        let key = EcdsaSigningKey::generate_pkcs8(algorithm).map_err(io::Error::other)?;
        let key = EcdsaSigningKey::from_pkcs8(&key, algorithm).map_err(io::Error::other)?;
        let public = key.to_public_key().map_err(io::Error::other)?;
        DnssecSigner::new(
            DNSKEY::from_key(&public),
            Box::new(key),
            Name::from_ascii(QUESTION).map_err(io::Error::other)?,
            Duration::from_secs(3600),
        )
    } else if matches!(
        workload,
        "dnssec_algorithm_14" | "dnssec_algorithm_14_expired_dnskey"
    ) {
        super::zone_signer_with_algorithm(
            QUESTION,
            hickory_resolver::proto::dnssec::Algorithm::ECDSAP384SHA384,
        )?
    } else if matches!(
        workload,
        "dnssec_algorithm_18"
            | "dnssec_algorithm_19"
            | "dnssec_algorithm_18_invalid"
            | "dnssec_algorithm_19_invalid"
            | "dnssec_algorithm_18_expired_rrsig"
            | "dnssec_algorithm_19_expired_rrsig"
            | "dnssec_algorithm_18_expired_dnskey"
            | "dnssec_algorithm_19_expired_dnskey"
            | "dnssec_algorithm_18_bad_dnskey_rrsig"
            | "dnssec_algorithm_19_bad_dnskey_rrsig"
            | "dnssec_algorithm_18_missing_dnskey_rrsig"
            | "dnssec_algorithm_19_missing_dnskey_rrsig"
            | "dnssec_algorithm_18_nodata"
            | "dnssec_algorithm_19_nodata"
            | "dnssec_algorithm_18_bad_denial"
            | "dnssec_algorithm_19_bad_denial"
            | "dnssec_algorithm_18_nxdomain"
            | "dnssec_algorithm_19_nxdomain"
            | "dnssec_algorithm_18_bad_nxdomain"
            | "dnssec_algorithm_19_bad_nxdomain"
    ) {
        super::zone_signer_with_algorithm(
            QUESTION,
            if workload.starts_with("dnssec_algorithm_19") {
                Algorithm::MTLMLDSA44
            } else {
                Algorithm::MLDSA44
            },
        )?
    } else {
        zone_signer(QUESTION)?
    };
    let scenario = if matches!(
        workload,
        "mixed_bogus" | "dnssec_algorithm_18_invalid" | "dnssec_algorithm_19_invalid"
    ) {
        Scenario::AlteredSignature
    } else {
        scenario
    };
    let answer_address = if workload == "signed_second" {
        crate::SECOND_ANSWER
    } else {
        crate::FIRST_ANSWER
    };
    let inception = OffsetDateTime::now_utc() - Duration::from_secs(60);
    let mut zone = SignedZone::with_keys(&parent, &child, answer_address)?;
    if workload.starts_with("dnssec_dual_") {
        let pq = super::zone_signer_with_algorithm(QUESTION, Algorithm::MLDSA44)?;
        let owner = child.signer_name();
        let ds_keys: &[&DnssecSigner] = if matches!(
            workload,
            "dnssec_dual_pq_only_valid" | "dnssec_dual_pq_only_bad_dnskey"
        ) {
            &[&pq]
        } else {
            &[&child, &pq]
        };
        zone.ds = signed_rrset(
            owner,
            RecordType::DS,
            ds_keys
                .iter()
                .map(|signer| {
                    let public = signer.key().to_public_key().map_err(io::Error::other)?;
                    DS::from_key(&public, owner, DigestType::SHA256)
                        .map(|ds| RData::DNSSEC(DNSSECRData::DS(ds)))
                        .map_err(io::Error::other)
                })
                .collect::<io::Result<Vec<_>>>()?,
            &[&parent],
        )?;
        zone.child_key = signed_rrset(
            owner,
            RecordType::DNSKEY,
            [&child, &pq].map(|signer| RData::DNSSEC(DNSSECRData::DNSKEY(signer.to_dnskey()))),
            &[&child, &pq],
        )?;
        zone.leaf = signed_rrset(
            owner,
            RecordType::A,
            [RData::A(A(answer_address))],
            &[&child, &pq],
        )?;
        match workload {
            "dnssec_dual_classical_leaf_bad" => {
                corrupt_signature(&mut zone.leaf, Algorithm::ED25519)?;
            }
            "dnssec_dual_pq_leaf_bad" => {
                corrupt_signature(&mut zone.leaf, Algorithm::MLDSA44)?;
            }
            "dnssec_dual_both_leaf_bad" => {
                corrupt_signature(&mut zone.leaf, Algorithm::ED25519)?;
                corrupt_signature(&mut zone.leaf, Algorithm::MLDSA44)?;
            }
            "dnssec_dual_pq_only_bad_dnskey" => {
                corrupt_signature(&mut zone.child_key, Algorithm::MLDSA44)?;
            }
            _ => {}
        }
    }
    let expired_inception =
        OffsetDateTime::now_utc() - child.sig_duration() - Duration::from_secs(60);
    if matches!(
        workload,
        "dnssec_algorithm_18_expired_rrsig" | "dnssec_algorithm_19_expired_rrsig"
    ) {
        zone.leaf = signed(
            &child,
            child.signer_name(),
            RData::A(A(answer_address)),
            expired_inception,
        )?;
    } else if matches!(
        workload,
        "dnssec_algorithm_14_expired_dnskey"
            | "dnssec_algorithm_15_expired_dnskey"
            | "dnssec_algorithm_18_expired_dnskey"
            | "dnssec_algorithm_19_expired_dnskey"
    ) {
        zone.child_key = signed(
            &child,
            child.signer_name(),
            RData::DNSSEC(DNSSECRData::DNSKEY(child.to_dnskey())),
            expired_inception,
        )?;
    } else if matches!(
        workload,
        "dnssec_algorithm_18_bad_dnskey_rrsig" | "dnssec_algorithm_19_bad_dnskey_rrsig"
    ) {
        alter_signature(&mut zone.child_key)?;
    } else if matches!(
        workload,
        "dnssec_algorithm_18_missing_dnskey_rrsig" | "dnssec_algorithm_19_missing_dnskey_rrsig"
    ) {
        zone.child_key.truncate(1);
    }
    if matches!(
        workload,
        "dnssec_algorithm_14_expired_dnskey"
            | "dnssec_algorithm_15_expired_dnskey"
            | "dnssec_algorithm_18_expired_rrsig"
            | "dnssec_algorithm_19_expired_rrsig"
            | "dnssec_algorithm_18_expired_dnskey"
            | "dnssec_algorithm_19_expired_dnskey"
    ) {
        let records = if matches!(
            workload,
            "dnssec_algorithm_18_expired_rrsig" | "dnssec_algorithm_19_expired_rrsig"
        ) {
            &zone.leaf
        } else {
            &zone.child_key
        };
        let signature = records[1]
            .try_borrow::<RRSIG>()
            .ok_or_else(|| io::Error::other("expired fixture lacks RRSIG"))?;
        if i64::from(signature.data().input().sig_expiration.get())
            >= OffsetDateTime::now_utc().unix_timestamp()
        {
            return Err(io::Error::other("expired fixture signature is still valid"));
        }
    }
    if let Some(algorithm) = dnssec_test_algorithm(workload) {
        if workload.starts_with("dnssec_unsupported_ds_") {
            zone.ds = dnssec_test_ds(&parent, &zone.ds, algorithm, false, inception)?;
        } else if workload.starts_with("dnssec_mixed_ds_") {
            zone.ds = dnssec_test_ds(&parent, &zone.ds, algorithm, true, inception)?;
        } else if workload.starts_with("dnssec_unsupported_rrsig_") {
            let Some(Record {
                data: RData::DNSSEC(DNSSECRData::RRSIG(signature)),
                ..
            }) = zone.leaf.last_mut()
            else {
                return Err(io::Error::other("algorithm test leaf lacks RRSIG"));
            };
            let mut input = signature.input().clone();
            input.algorithm = hickory_resolver::proto::dnssec::Algorithm::Unknown(algorithm);
            *signature = RRSIG::from_sig(input, signature.sig().to_vec());
        }
    }
    if matches!(workload, "signed_ecs" | "altered_signature_ecs") {
        // Check the generated fixture before the pinned server sees it. The
        // altered response must fail the same cryptographic verifier.
        let key = child.to_dnskey();
        for (records, valid) in [(&zone.leaf, true), (&zone.altered_leaf, false)] {
            let signature = records[1]
                .try_borrow::<RRSIG>()
                .ok_or_else(|| io::Error::other("signed ECS fixture lacks RRSIG"))?;
            let verified = key
                .verify_rrsig(
                    child.signer_name(),
                    DNSClass::IN,
                    signature.data(),
                    records[..1].iter(),
                )
                .is_ok();
            if verified != valid {
                return Err(io::Error::other("signed ECS fixture verification failed"));
            }
        }
    }
    let second_signature = if workload == "signed_dual_signature" {
        let mut records = signed(
            &child,
            child.signer_name(),
            RData::A(A(crate::FIRST_ANSWER)),
            inception + Duration::from_secs(1),
        )?;
        let second = records
            .pop()
            .ok_or_else(|| io::Error::other("second signature missing"))?;
        let key = child.to_dnskey();
        for record in [&zone.leaf[1], &second] {
            let signature = record
                .try_borrow::<RRSIG>()
                .ok_or_else(|| io::Error::other("generated signature has wrong record type"))?;
            key.verify_rrsig(
                child.signer_name(),
                DNSClass::IN,
                signature.data(),
                zone.leaf[..1].iter(),
            )
            .map_err(io::Error::other)?;
        }
        Some(second)
    } else {
        None
    };
    let mut stale_leaf = if stale {
        Some(StaleLeaf::new(
            &child,
            inception,
            matches!(
                workload,
                "stale_bogus_early"
                    | "stale_bogus_late"
                    | "stale_aaaa_bogus_early"
                    | "stale_aaaa_bogus_late"
            ),
            workload == "stale_signature_expiry",
            workload.starts_with("stale_aaaa_"),
            coordination.ok_or_else(|| {
                io::Error::other("stale reference peer requires a coordination directory")
            })?,
        )?)
    } else {
        None
    };
    let dnskey = |signer: &DnssecSigner| -> io::Result<Vec<Record>> {
        signed(
            signer,
            signer.signer_name(),
            RData::DNSSEC(DNSSECRData::DNSKEY(signer.to_dnskey())),
            inception,
        )
    };
    let root_key = dnskey(&root)?;
    let com_key = dnskey(&com)?;
    let com_ds = delegation(&root, &com, inception)?;
    let parent_ds = delegation(&com, &parent, inception)?;

    if let PeerMode::Encrypted(transport) = mode {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        use std::sync::{Arc, Mutex};
        let folder = coordination.ok_or_else(|| io::Error::other("missing fixture directory"))?;
        let listener = tokio::net::TcpListener::bind(address).await?;
        let certificate = CertificateDer::from(std::fs::read(folder.join("cert.der"))?);
        let private = PrivateKeyDer::try_from(std::fs::read(folder.join("key.der"))?)
            .map_err(io::Error::other)?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let key = rustls::sign::CertifiedKey::from_der(vec![certificate], private, &provider)
            .map_err(io::Error::other)?;
        let mut tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(io::Error::other)?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(NamedCertificate(Arc::new(key))));
        tls.alpn_protocols = vec![transport.alpn()];
        let trace = Arc::new(Mutex::new(encrypted_peer::Trace::default()));
        let log = trace.clone();
        let respond: encrypted_peer::Responder = Arc::new(move |message, question| {
            let (source, sni, connection, dnssec_ok, listener, alpn) = {
                let state = log.lock().unwrap();
                let event = state
                    .queries
                    .last()
                    .ok_or_else(|| io::Error::other("missing TLS request"))?;
                (
                    event.source,
                    event.sni.clone(),
                    event.connection,
                    event.dnssec_ok,
                    event.listener,
                    event.alpn.clone(),
                )
            };
            let records = match (question.name().to_ascii().as_str(), question.query_type()) {
                (".", RecordType::DNSKEY) => Some(&root_key),
                ("com.", RecordType::DNSKEY) => Some(&com_key),
                ("com.", RecordType::DS) => Some(&com_ds),
                (PARENT, RecordType::DS) => Some(&parent_ds),
                _ => None,
            };
            let mut reply = if let Some(records) = records {
                let mut reply = encrypted_peer::response(message, question);
                reply.add_answers(records.iter().cloned());
                reply
            } else {
                zone.respond(scenario, message, question)?
            };
            if question.name().to_ascii() == QUESTION
                && question.query_type() == RecordType::A
                && let Some(subnet) = one_ecs(message)?
            {
                let scope = match subnet.addr() {
                    IpAddr::V4(_) => 24,
                    IpAddr::V6(_) => 56,
                };
                if subnet.source_prefix() < scope {
                    return Err(io::Error::other(
                        "signed encrypted peer leaf source is outside fixture",
                    ));
                }
                reply
                    .edns
                    .get_or_insert_with(Edns::new)
                    .options_mut()
                    .insert(EdnsOption::Subnet(ClientSubnet::new(
                        subnet.addr(),
                        subnet.source_prefix(),
                        scope,
                    )));
            }
            let record = serde_json::json!({
                "transport":transport, "source":source, "sni":sni,
                "connection":connection, "type":u16::from(question.query_type()),
                "cd":message.metadata.checking_disabled, "do":dnssec_ok,
                "listener":listener, "alpn":alpn,
                "ecs_request":one_ecs(message)?.map(EcsFields::from),
                "ecs_response":one_ecs(&reply)?.map(EcsFields::from),
            });
            let mut output = io::stdout().lock();
            writeln!(output, "{record}")?;
            output.flush()?;
            Ok(reply)
        });
        ready(&root)?;
        return encrypted_peer::serve_with_gate(
            &listener, tls, transport, &trace, respond, true, None,
        )
        .await;
    }

    let root_socket = tokio::net::UdpSocket::bind(address).await?;
    let tcp_listener = if iterative || matches!(mode, PeerMode::Forwarded) {
        Some(tokio::net::TcpListener::bind(address).await?)
    } else {
        None
    };
    let children = if client_tree || matches!(mode, PeerMode::Delegated) {
        Some([
            tokio::net::UdpSocket::bind((child_peers[0], 53)).await?,
            tokio::net::UdpSocket::bind((child_peers[1], 53)).await?,
            tokio::net::UdpSocket::bind((child_peers[2], 53)).await?,
        ])
    } else {
        None
    };
    let child_tcp = if children.is_some() {
        Some([
            tokio::net::TcpListener::bind((child_peers[0], 53)).await?,
            tokio::net::TcpListener::bind((child_peers[1], 53)).await?,
            tokio::net::TcpListener::bind((child_peers[2], 53)).await?,
        ])
    } else {
        None
    };
    ready(&root)?;
    let mut buffer = [0; 4096];
    loop {
        let (socket, packet, from, tcp_stream) = if let Some(listener) = &tcp_listener {
            tokio::select! {
                incoming = receive(&root_socket, children.as_ref(), &mut buffer) => {
                    let (socket, size, from) = incoming?;
                    (socket, buffer[..size].to_vec(), from, None)
                }
                accepted = accept_peer(listener, child_tcp.as_ref()) => {
                    use tokio::io::AsyncReadExt as _;

                    let (index, mut stream, from) = accepted?;
                    let socket = if index == 0 {
                        &root_socket
                    } else {
                        &children.as_ref().expect("TCP child has a UDP counterpart")[index - 1]
                    };
                    let mut length = [0; 2];
                    stream.read_exact(&mut length).await?;
                    let mut packet = vec![0; usize::from(u16::from_be_bytes(length))];
                    stream.read_exact(&mut packet).await?;
                    (socket, packet, from, Some(stream))
                }
            }
        } else {
            let (socket, size, from) =
                receive(&root_socket, children.as_ref(), &mut buffer).await?;
            (socket, buffer[..size].to_vec(), from, None)
        };
        let listener = socket.local_addr()?;
        let receiver = listener.ip();
        let message = Message::from_vec(&packet).map_err(io::Error::other)?;
        let [question] = message.queries.as_slice() else {
            return Err(io::Error::other("expected one reference peer question"));
        };
        let name = question.name().to_ascii();
        let kind = question.query_type();
        let records = match (name.as_str(), kind) {
            (".", RecordType::DNSKEY) => Some(&root_key),
            ("com.", RecordType::DNSKEY) => Some(&com_key),
            ("com.", RecordType::DS) => Some(&com_ds),
            (PARENT, RecordType::DS) => Some(&parent_ds),
            _ => None,
        };
        let mut leaf_phase = None;
        // An original iterative lookup may ask the full name at each delegation
        // instead of using Hickory's NS minimisation. Never answer a leaf A from
        // the root, com or example.com authority.
        if client_tree {
            let required = match (name.as_str(), kind) {
                (".", RecordType::DNSKEY) | ("com.", RecordType::DS) => Some(address.ip()),
                ("com.", RecordType::DNSKEY) | (PARENT, RecordType::DS) => {
                    Some(IpAddr::V4(child_peers[0]))
                }
                (PARENT, RecordType::DNSKEY) | (QUESTION, RecordType::DS) => {
                    Some(IpAddr::V4(child_peers[1]))
                }
                (QUESTION, RecordType::DNSKEY) => Some(IpAddr::V4(child_peers[2])),
                _ => None,
            };
            if let Some(required) = required
                && receiver != required
            {
                return Err(io::Error::other(format!(
                    "delegation data for {name} {kind:?} went to {receiver}, not {required}"
                )));
            }
        }
        let requested_do = message
            .edns
            .as_ref()
            .is_some_and(|edns| edns.flags().dnssec_ok);
        let is_cut = client_tree
            && matches!(kind, RecordType::A | RecordType::NS)
            && name != "."
            && receiver != child_peers[2];
        let mut reply = if is_cut {
            let (cut, next, proof) = if receiver == address.ip() {
                ("com.", child_peers[0], com_ds.as_slice())
            } else if receiver == child_peers[0] {
                (PARENT, child_peers[1], parent_ds.as_slice())
            } else {
                let proof = match scenario {
                    Scenario::InsecureDelegation => &zone.insecure[2..],
                    Scenario::WrongDelegationKey => zone.wrong_ds.as_slice(),
                    _ => zone.ds.as_slice(),
                };
                (QUESTION, child_peers[2], proof)
            };
            if name != cut && !name.ends_with(&format!(".{cut}")) {
                return Err(io::Error::other(format!(
                    "unexpected referral for {question} at {receiver}"
                )));
            }
            let mut reply = referral(&message, question, cut, next.into())?;
            if requested_do {
                reply.add_authorities(proof.iter().cloned());
            }
            reply
        } else if client_tree && kind == RecordType::NS && name == "." && receiver == address.ip() {
            let mut reply = encrypted_peer::response(&message, question);
            let host = Name::from_ascii("a.root.test.").map_err(io::Error::other)?;
            let ns = RData::NS(NS(host.clone()));
            if requested_do {
                reply.add_answers(signed(&root, &Name::root(), ns, inception)?);
            } else {
                reply.add_answer(Record::from_rdata(Name::root(), 60, ns));
            }
            reply.add_additional(Record::from_rdata(
                host,
                60,
                RData::A(A(match address.ip() {
                    IpAddr::V4(ip) => ip,
                    _ => return Err(io::Error::other("expected IPv4 root")),
                })),
            ));
            reply
        } else if iterative
            && kind == RecordType::NS
            && matches!(name.as_str(), "com." | PARENT | QUESTION)
        {
            if children.is_none() {
                referral(&message, question, &name, address.ip())?
            } else if receiver == child_peers[2] && name == QUESTION {
                // For an unsigned child Hickory asks the child itself for its apex NS.
                let mut reply = encrypted_peer::response(&message, question);
                let server = Name::from_ascii(format!("ns.{name}")).map_err(io::Error::other)?;
                reply.add_answer(Record::from_rdata(
                    question.name().clone(),
                    60,
                    RData::NS(NS(server)),
                ));
                reply
            } else {
                let next = match name.as_str() {
                    "com." => child_peers[0],
                    PARENT => child_peers[1],
                    _ => child_peers[2],
                };
                referral(&message, question, &name, next.into())?
            }
        } else if let Some(records) = records {
            let mut reply = encrypted_peer::response(&message, question);
            reply.add_answers(records.iter().cloned());
            reply
        } else if name == QUESTION
            && let Some(leaf) = &mut stale_leaf
            && kind == leaf.kind
        {
            if !message
                .edns
                .as_ref()
                .is_some_and(|edns| edns.flags().dnssec_ok)
            {
                return Err(io::Error::other("signed stale peer requires DO"));
            }
            let (phase, records) = leaf.answer();
            leaf_phase = Some(phase);
            let mut reply = encrypted_peer::response(&message, question);
            reply.add_answers(records.iter().cloned());
            reply
        } else if name == QUESTION
            && kind == RecordType::A
            && matches!(
                workload,
                "nodata"
                    | "bad_denial"
                    | "wrong_nodata_bitmap"
                    | "dnssec_algorithm_18_nodata"
                    | "dnssec_algorithm_19_nodata"
                    | "dnssec_algorithm_18_bad_denial"
                    | "dnssec_algorithm_19_bad_denial"
            )
        {
            use super::{NSEC, SOA};
            let apex = child.signer_name();
            let ns = Name::from_ascii("ns.lab.example.com.").map_err(io::Error::other)?;
            let mail = Name::from_ascii("hostmaster.lab.example.com.").map_err(io::Error::other)?;
            let soa = RData::SOA(SOA::new(ns.clone(), mail, 1, 60, 60, 600, 60));
            let mut types = vec![
                RecordType::NS,
                RecordType::SOA,
                RecordType::RRSIG,
                RecordType::NSEC,
                RecordType::DNSKEY,
            ];
            if workload == "wrong_nodata_bitmap" {
                types.push(RecordType::A);
            }
            let proof = RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(ns, types)));
            let mut denial = signed(&child, apex, proof, inception)?;
            if matches!(
                workload,
                "bad_denial" | "dnssec_algorithm_18_bad_denial" | "dnssec_algorithm_19_bad_denial"
            ) {
                alter_signature(&mut denial)?;
            }
            let mut reply = encrypted_peer::response(&message, question);
            reply.metadata.authoritative = true;
            reply.add_authorities(signed(&child, apex, soa, inception)?);
            reply.add_authorities(denial);
            reply
        } else if name == DENIED_NAME
            && matches!(kind, RecordType::A | RecordType::NS)
            && matches!(
                workload,
                "nxdomain"
                    | "bad_nxdomain"
                    | "wrong_nxdomain_interval"
                    | "dnssec_algorithm_18_nxdomain"
                    | "dnssec_algorithm_19_nxdomain"
                    | "dnssec_algorithm_18_bad_nxdomain"
                    | "dnssec_algorithm_19_bad_nxdomain"
            )
        {
            use super::{NSEC, SOA};
            let apex = child.signer_name();
            let ns = Name::from_ascii("ns.lab.example.com.").map_err(io::Error::other)?;
            let mail = Name::from_ascii("hostmaster.lab.example.com.").map_err(io::Error::other)?;
            let soa = RData::SOA(SOA::new(ns, mail, 1, 60, 60, 600, 60));
            // The apex-to-z interval denies both the absent owner and its
            // wildcard. The zone's apex still exists and signs this proof.
            let next_name = if workload == "wrong_nxdomain_interval" {
                "a.lab.example.com."
            } else {
                "z.lab.example.com."
            };
            let proof = RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                Name::from_ascii(next_name).map_err(io::Error::other)?,
                [
                    RecordType::NS,
                    RecordType::SOA,
                    RecordType::RRSIG,
                    RecordType::NSEC,
                    RecordType::DNSKEY,
                ],
            )));
            let mut denial = signed(&child, apex, proof, inception)?;
            if matches!(
                workload,
                "bad_nxdomain"
                    | "dnssec_algorithm_18_bad_nxdomain"
                    | "dnssec_algorithm_19_bad_nxdomain"
            ) {
                alter_signature(&mut denial)?;
            }
            let mut reply = encrypted_peer::response(&message, question);
            reply.metadata.authoritative = true;
            reply.metadata.response_code = ResponseCode::NXDomain;
            reply.add_authorities(signed(&child, apex, soa, inception)?);
            reply.add_authorities(denial);
            reply
        } else {
            zone.respond(scenario, &message, question)?
        };
        if name == QUESTION
            && kind == RecordType::A
            && let Some(signature) = &second_signature
        {
            reply.add_answer(signature.clone());
        }
        let ecs_workload = matches!(workload, "signed_ecs" | "altered_signature_ecs")
            || one_ecs(&message)?.is_some();
        if ecs_workload && name == QUESTION && kind == RecordType::A {
            let subnet = one_ecs(&message)?
                .ok_or_else(|| io::Error::other("signed ECS peer leaf request omitted ECS"))?;
            if !matches!(subnet.addr(), IpAddr::V4(_)) || subnet.source_prefix() < 24 {
                return Err(io::Error::other(
                    "signed ECS peer leaf source is outside fixture",
                ));
            }
            reply
                .edns
                .get_or_insert_with(Edns::new)
                .options_mut()
                .insert(EdnsOption::Subnet(ClientSubnet::new(
                    subnet.addr(),
                    subnet.source_prefix(),
                    24,
                )));
        }
        if iterative && !(kind == RecordType::NS && reply.answers.is_empty()) {
            reply.metadata.authoritative = true;
        }
        if workload == "unsolicited_ecs"
            && client_tree
            && receiver == child_peers[2]
            && name == QUESTION
            && kind == RecordType::A
        {
            if message
                .edns
                .as_ref()
                .is_some_and(|edns| edns.options().get(EdnsCode::Subnet).is_some())
            {
                return Err(io::Error::other("iterative control unexpectedly sent ECS"));
            }
            let mut edns = Edns::new();
            edns.set_max_payload(1232);
            edns.options_mut()
                .insert(EdnsOption::Subnet(ClientSubnet::new(
                    IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)),
                    24,
                    24,
                )));
            reply.set_edns(edns);
        }
        if children.is_some() {
            reply.metadata.recursion_available = false;
            reply.metadata.recursion_desired = client_tree && message.metadata.recursion_desired;
        }
        let mut reply_wire = reply.to_vec().map_err(io::Error::other)?;
        if tcp_stream.is_none() {
            let udp_limit = message
                .edns
                .as_ref()
                .map_or(512, |edns| usize::from(edns.max_payload().max(512)));
            if reply_wire.len() > udp_limit {
                reply.metadata.truncation = true;
                reply.answers.clear();
                reply.authorities.clear();
                reply.additionals.clear();
                reply_wire = reply.to_vec().map_err(io::Error::other)?;
            }
        }
        let response_hex = (ecs_workload
            || workload == "unsolicited_ecs"
                && client_tree
                && receiver == child_peers[2]
                && name == QUESTION
                && kind == RecordType::A)
            .then(|| packet_hex(&reply_wire));
        let request_ecs = if ecs_workload {
            one_ecs(&message)?.map(EcsFields::from)
        } else {
            None
        };
        let response_ecs = if ecs_workload {
            one_ecs(&reply)?.map(EcsFields::from)
        } else {
            None
        };
        observe(PeerQuery {
            receiver,
            listener: (client_tree || matches!(mode, PeerMode::Forwarded | PeerMode::Paired(_)))
                .then_some(listener),
            name,
            kind: u16::from(kind),
            source: from.ip(),
            rd: message.metadata.recursion_desired,
            ecs: (ecs_workload || !matches!(mode, PeerMode::ReferenceCapture)).then(|| {
                message
                    .edns
                    .as_ref()
                    .is_some_and(|edns| edns.options().get(EdnsCode::Subnet).is_some())
            }),
            ecs_request: request_ecs,
            ecs_response: response_ecs,
            request_hex: ecs_workload.then(|| packet_hex(&packet)),
            unknown_edns: (workload == "signed_edns_option").then(|| {
                message
                    .edns
                    .as_ref()
                    .is_some_and(|edns| edns.options().get(EdnsCode::Unknown(65_001)).is_some())
            }),
            response_hex,
            request_id: (workload == "unsolicited_ecs" && client_tree)
                .then_some(message.metadata.id),
            dnssec_ok: message
                .edns
                .as_ref()
                .is_some_and(|edns| edns.flags().dnssec_ok),
            cd: message.metadata.checking_disabled,
            leaf: leaf_phase,
        })?;
        // Do not release either cold answer until both independent listeners
        // have recorded the A request. A wrongly coalesced lookup times out.
        if let PeerMode::Paired(barrier) = &mode
            && kind == RecordType::A
        {
            barrier.wait().await;
        }
        if leaf_phase == Some("refresh")
            && let Some(leaf) = &stale_leaf
        {
            leaf.wait_for_release().await?;
        }
        if let Some(mut stream) = tcp_stream {
            use tokio::io::AsyncWriteExt as _;

            let length = u16::try_from(reply_wire.len())
                .map_err(|_| io::Error::other("DNS response exceeds TCP framing limit"))?;
            stream.write_all(&length.to_be_bytes()).await?;
            stream.write_all(&reply_wire).await?;
        } else {
            socket.send_to(&reply_wire, from).await?;
        }
    }
}

async fn accept_peer(
    root: &tokio::net::TcpListener,
    children: Option<&[tokio::net::TcpListener; 3]>,
) -> io::Result<(usize, tokio::net::TcpStream, SocketAddr)> {
    let Some(children) = children else {
        return root.accept().await.map(|(stream, peer)| (0, stream, peer));
    };
    tokio::select! {
        result = root.accept() => result.map(|(stream, peer)| (0, stream, peer)),
        result = children[0].accept() => result.map(|(stream, peer)| (1, stream, peer)),
        result = children[1].accept() => result.map(|(stream, peer)| (2, stream, peer)),
        result = children[2].accept() => result.map(|(stream, peer)| (3, stream, peer)),
    }
}

fn referral(
    message: &Message,
    question: &hickory_resolver::proto::op::Query,
    name: &str,
    address: IpAddr,
) -> io::Result<Message> {
    let owner = Name::from_ascii(name).map_err(io::Error::other)?;
    let server = Name::from_ascii(format!("ns.{name}")).map_err(io::Error::other)?;
    let mut reply = encrypted_peer::response(message, question);
    reply.add_authority(Record::from_rdata(owner, 60, RData::NS(NS(server.clone()))));
    if let IpAddr::V4(address) = address {
        reply.add_additional(Record::from_rdata(server, 60, RData::A(A(address))));
    }
    Ok(reply)
}

#[derive(Deserialize)]
struct StaleInputs {
    address: IpAddr,
    replacement_address: IpAddr,
    prime_ttl: u32,
    replacement_ttl: u32,
}

struct StaleLeaf<'a> {
    kind: RecordType,
    initial: Vec<Record>,
    replacement: Vec<Record>,
    served_initial: bool,
    coordination: &'a Path,
}

impl<'a> StaleLeaf<'a> {
    fn new(
        child: &DnssecSigner,
        inception: OffsetDateTime,
        bogus: bool,
        short_lived: bool,
        ipv6: bool,
        coordination: &'a Path,
    ) -> io::Result<Self> {
        let input = if ipv6 {
            include_str!("../../../../evidence/s05/resolver-signed-stale-aaaa-inputs.json")
        } else {
            include_str!("../../../../evidence/s05/resolver-signed-stale-inputs.json")
        };
        let spec: StaleInputs = serde_json::from_str(input)?;
        let record = |address| match address {
            IpAddr::V4(address) if !ipv6 => Ok(RData::A(A(address))),
            IpAddr::V6(address) if ipv6 => Ok(RData::AAAA(AAAA(address))),
            _ => Err(io::Error::other("stale fixture address family differs")),
        };
        // Backdate only the synthetic initial leaf to give it a short validity window.
        let prime_inception = if short_lived {
            OffsetDateTime::now_utc() + SHORT_SIGNATURE_LIFETIME - child.sig_duration()
        } else {
            inception
        };
        let initial = signed_with_ttl(
            child,
            child.signer_name(),
            record(spec.address)?,
            prime_inception,
            spec.prime_ttl,
        )?;
        let mut replacement = signed_with_ttl(
            child,
            child.signer_name(),
            record(spec.replacement_address)?,
            inception,
            spec.replacement_ttl,
        )?;
        if bogus {
            alter_signature(&mut replacement)?;
        }
        Ok(Self {
            kind: if ipv6 {
                RecordType::AAAA
            } else {
                RecordType::A
            },
            initial,
            replacement,
            served_initial: false,
            coordination,
        })
    }

    fn answer(&mut self) -> (&'static str, &[Record]) {
        if self.served_initial {
            ("refresh", &self.replacement)
        } else {
            self.served_initial = true;
            ("prime", &self.initial)
        }
    }

    async fn wait_for_release(&self) -> io::Result<()> {
        std::fs::write(self.coordination.join("refresh-held"), b"")?;
        let release = self.coordination.join("release-refresh");
        tokio::time::timeout(Duration::from_secs(5), async {
            while !release.try_exists()? {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            Ok(())
        })
        .await?
    }
}

fn write_anchor(root: &DnssecSigner, anchor: &Path) -> io::Result<()> {
    let public = root.key().to_public_key().map_err(io::Error::other)?;
    let ds = super::DS::from_key(&public, root.signer_name(), DigestType::SHA256)
        .map_err(io::Error::other)?;
    let mut digest = String::new();
    for byte in ds.digest() {
        write!(&mut digest, "{byte:02x}").expect("writing hex to a string");
    }
    let temporary = anchor.with_extension("tmp");
    std::fs::write(
        &temporary,
        format!(
            "<TrustAnchor><KeyDigest><KeyTag>{}</KeyTag><Algorithm>15</Algorithm><DigestType>2</DigestType><Digest>{digest}</Digest></KeyDigest></TrustAnchor>",
            ds.key_tag(),
        ),
    )?;
    std::fs::rename(temporary, anchor)
}
