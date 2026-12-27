//! RFC 6672 proofs for unsigned CNAMEs synthesized from response-local DNAMEs.
use crate::proto::{
    dnssec::{rdata::RRSIG, Proof},
    rr::{Name, RData, Record, RecordType},
};

/// Candidate owners are identified before signature verification. This only
/// defers ordinary CNAME verification; it grants no proof or cache admission.
pub(super) fn unsigned_alias_owners(records: &[Record]) -> Vec<Name> {
    if !records
        .iter()
        .any(|record| record.record_type() == RecordType::DNAME)
    {
        return Vec::new();
    }
    records
        .iter()
        .filter_map(|record| {
            if record.record_type() != RecordType::CNAME
                || records.iter().any(|sig| {
                    sig.name == record.name
                        && sig
                            .try_borrow::<RRSIG>()
                            .is_some_and(|sig| sig.data().input().type_covered == RecordType::CNAME)
                })
                || !records.iter().any(|dname| {
                    dname.record_type() == RecordType::DNAME
                        && dname.name != record.name
                        && dname.name.zone_of(&record.name)
                })
            {
                return None;
            }
            Some(record.name.clone())
        })
        .collect()
}

/// Authenticate only exact subtree substitutions from a determinate DNAME
/// proof in this answer. Signed CNAMEs retain ordinary RRset verification.
/// Derived aliases cannot outlive the received or authenticated DNAME TTL.
pub(super) fn authenticate_aliases(records: &mut [Record], owners: &[Name]) {
    if owners.is_empty() {
        return;
    }
    let proofs: Vec<_> = records
        .iter()
        .enumerate()
        .filter_map(|(index, record)| {
            if record.record_type() != RecordType::CNAME || !owners.contains(&record.name) {
                return None;
            }
            alias_proof(record, records).map(|(proof, ttl)| (index, proof, ttl))
        })
        .collect();
    for (index, proof, ttl) in proofs {
        records[index].proof = proof;
        records[index].ttl = records[index].ttl.min(ttl);
    }
}

fn alias_proof(alias: &Record, records: &[Record]) -> Option<(Proof, u32)> {
    let RData::CNAME(target) = &alias.data else {
        return None;
    };
    if records
        .iter()
        .filter(|record| record.name == alias.name && record.record_type() == RecordType::CNAME)
        .count()
        != 1
    {
        return None;
    }
    let owner = records
        .iter()
        .filter(|record| {
            record.record_type() == RecordType::DNAME
                && record.dns_class == alias.dns_class
                && record.name != alias.name
                && record.name.zone_of(&alias.name)
        })
        .max_by_key(|record| record.name.iter().count())?;
    if records
        .iter()
        .filter(|record| record.name == owner.name && record.record_type() == RecordType::DNAME)
        .count()
        != 1
    {
        return None;
    }
    let RData::DNAME(destination) = &owner.data else {
        return None;
    };
    if !matches!(owner.proof, Proof::Secure | Proof::Insecure) {
        return None;
    }
    if owner.proof == Proof::Secure
        && !records.iter().any(|signature| {
            signature.name == owner.name
                && signature.proof == Proof::Secure
                && signature.try_borrow::<RRSIG>().is_some_and(|signature| {
                    let input = signature.data().input();
                    input.type_covered == RecordType::DNAME
                        && usize::from(input.num_labels) == owner.name.iter().count()
                })
        })
    {
        return None;
    }
    let prefix = alias.name.iter().count() - owner.name.iter().count();
    let derived =
        Name::from_labels(alias.name.iter().take(prefix).chain(destination.0.iter())).ok()?;
    (derived == target.0).then_some((owner.proof, owner.ttl))
}
