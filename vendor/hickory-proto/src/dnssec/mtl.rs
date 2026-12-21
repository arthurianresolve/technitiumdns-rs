//! Verification of draft-07 MTL-ML-DSA-44 RRSIGs (DNSSEC algorithm 19).

use alloc::{collections::VecDeque, sync::Arc, vec::Vec};
use ml_dsa::{
    signature::Verifier as _, MlDsa44, Signature as MlDsaSignature,
    VerifyingKey as MlDsaVerifyingKey,
};
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    CShake128, CShake128Core,
};
use std::sync::{Mutex, OnceLock};

use crate::{error::ProtoResult, ProtoError};

const SID_LEN: usize = 32;
const HASH_LEN: usize = 16;
const ML_DSA_44_SIGNATURE_LEN: usize = 2420;
const MAX_TREE_DEPTH: usize = 64;
const MAX_CACHED_LADDERS: usize = 64;

#[derive(Clone, Debug, Eq, PartialEq)]
struct Rung {
    left: u64,
    right: u64,
    hash: [u8; HASH_LEN],
}

struct Path<'a> {
    sid: [u8; SID_LEN],
    randomizer: [u8; HASH_LEN],
    leaf_index: u64,
    siblings: &'a [u8],
}

struct SignedLadder<'a> {
    signed_bytes: &'a [u8],
    signature: &'a [u8],
    rungs: Vec<Rung>,
}

struct ParsedSignature<'a> {
    path: Path<'a>,
    ladder: Option<SignedLadder<'a>>,
}

struct CacheEntry {
    public_key: Vec<u8>,
    sid: [u8; SID_LEN],
    rungs: Arc<[Rung]>,
}

#[derive(Default)]
struct LadderCache {
    entries: VecDeque<CacheEntry>,
}

impl LadderCache {
    fn matching(&self, public_key: &[u8], sid: &[u8; SID_LEN]) -> Vec<Arc<[Rung]>> {
        self.entries
            .iter()
            .filter(|entry| entry.public_key == public_key && &entry.sid == sid)
            .map(|entry| Arc::clone(&entry.rungs))
            .collect()
    }

    fn insert(&mut self, public_key: &[u8], sid: [u8; SID_LEN], rungs: Vec<Rung>) {
        if let Some(position) = self.entries.iter().position(|entry| {
            entry.public_key == public_key && entry.sid == sid && entry.rungs.as_ref() == rungs
        }) {
            self.entries.remove(position);
        }
        if self.entries.len() == MAX_CACHED_LADDERS {
            self.entries.pop_front();
        }
        self.entries.push_back(CacheEntry {
            public_key: public_key.to_vec(),
            sid,
            rungs: rungs.into(),
        });
    }
}

static LADDER_CACHE: OnceLock<Mutex<LadderCache>> = OnceLock::new();

pub(super) fn verify(
    message: &[u8],
    signature: &[u8],
    public_key: &[u8],
    key: &MlDsaVerifyingKey<MlDsa44>,
) -> ProtoResult<()> {
    let cache = LADDER_CACHE.get_or_init(|| Mutex::new(LadderCache::default()));
    verify_with_cache(message, signature, public_key, key, cache)
}

fn verify_with_cache(
    message: &[u8],
    signature: &[u8],
    public_key: &[u8],
    key: &MlDsaVerifyingKey<MlDsa44>,
    cache: &Mutex<LadderCache>,
) -> ProtoResult<()> {
    let parsed = parse(signature)?;
    let hashes = path_hashes(message, &parsed.path)?;

    if let Some(ladder) = parsed.ladder {
        let underlying = MlDsaSignature::<MlDsa44>::try_from(ladder.signature)
            .map_err(|_| invalid_signature())?;
        key.verify(ladder.signed_bytes, &underlying)
            .map_err(|_| invalid_signature())?;
        if !matches_rung(&parsed.path, &hashes, &ladder.rungs) {
            return Err(invalid_signature());
        }
        cache.lock().map_err(|_| invalid_signature())?.insert(
            public_key,
            parsed.path.sid,
            ladder.rungs,
        );
        return Ok(());
    }

    let candidates = cache
        .lock()
        .map_err(|_| invalid_signature())?
        .matching(public_key, &parsed.path.sid);
    if candidates
        .iter()
        .any(|rungs| matches_rung(&parsed.path, &hashes, rungs))
    {
        Ok(())
    } else {
        Err(invalid_signature())
    }
}

fn invalid_signature() -> ProtoError {
    ProtoError::from("invalid MTL-ML-DSA-44 signature")
}

fn take<const N: usize>(data: &[u8], offset: &mut usize) -> ProtoResult<[u8; N]> {
    let end = offset.checked_add(N).ok_or_else(invalid_signature)?;
    let bytes = data.get(*offset..end).ok_or_else(invalid_signature)?;
    let mut value = [0; N];
    value.copy_from_slice(bytes);
    *offset = end;
    Ok(value)
}

fn read_u16(data: &[u8], offset: &mut usize) -> ProtoResult<u16> {
    Ok(u16::from_be_bytes(take(data, offset)?))
}

fn read_u32(data: &[u8], offset: &mut usize) -> ProtoResult<u32> {
    Ok(u32::from_be_bytes(take(data, offset)?))
}

fn read_u64(data: &[u8], offset: &mut usize) -> ProtoResult<u64> {
    Ok(u64::from_be_bytes(take(data, offset)?))
}

fn perfect_tree(left: u64, right: u64) -> bool {
    if right < left {
        return false;
    }
    let width = u128::from(right) - u128::from(left) + 1;
    width.is_power_of_two() && u128::from(left) % width == 0
}

fn parse(signature: &[u8]) -> ProtoResult<ParsedSignature<'_>> {
    let mut offset = 0;
    if read_u16(signature, &mut offset)? != 0 {
        return Err(invalid_signature());
    }
    let sid = take(signature, &mut offset)?;
    let randomizer = take(signature, &mut offset)?;
    let leaf_index = read_u64(signature, &mut offset)?;
    let rung_left = read_u64(signature, &mut offset)?;
    let rung_right = read_u64(signature, &mut offset)?;
    let sibling_count = usize::from(read_u16(signature, &mut offset)?);
    if sibling_count > MAX_TREE_DEPTH || !perfect_tree(rung_left, rung_right) {
        return Err(invalid_signature());
    }
    let width = 1u128 << sibling_count;
    let expected_left = (u128::from(leaf_index) / width) * width;
    if u128::from(rung_left) != expected_left || u128::from(rung_right) != expected_left + width - 1
    {
        return Err(invalid_signature());
    }
    let sibling_bytes = sibling_count
        .checked_mul(HASH_LEN)
        .ok_or_else(invalid_signature)?;
    let sibling_end = offset
        .checked_add(sibling_bytes)
        .ok_or_else(invalid_signature)?;
    let siblings = signature
        .get(offset..sibling_end)
        .ok_or_else(invalid_signature)?;
    offset = sibling_end;
    let path = Path {
        sid,
        randomizer,
        leaf_index,
        siblings,
    };
    if offset == signature.len() {
        return Ok(ParsedSignature { path, ladder: None });
    }

    let ladder_start = offset;
    if read_u16(signature, &mut offset)? != 0 || take::<SID_LEN>(signature, &mut offset)? != sid {
        return Err(invalid_signature());
    }
    let rung_count = usize::from(read_u16(signature, &mut offset)?);
    if !(1..=MAX_TREE_DEPTH).contains(&rung_count) {
        return Err(invalid_signature());
    }
    let mut rungs = Vec::with_capacity(rung_count);
    for _ in 0..rung_count {
        let left = read_u64(signature, &mut offset)?;
        let right = read_u64(signature, &mut offset)?;
        let hash = take(signature, &mut offset)?;
        if !perfect_tree(left, right) {
            return Err(invalid_signature());
        }
        rungs.push(Rung { left, right, hash });
    }
    let signed_bytes = signature
        .get(ladder_start..offset)
        .ok_or_else(invalid_signature)?;
    if usize::try_from(read_u32(signature, &mut offset)?).ok() != Some(ML_DSA_44_SIGNATURE_LEN) {
        return Err(invalid_signature());
    }
    let underlying = signature.get(offset..).ok_or_else(invalid_signature)?;
    if underlying.len() != ML_DSA_44_SIGNATURE_LEN {
        return Err(invalid_signature());
    }
    Ok(ParsedSignature {
        path,
        ladder: Some(SignedLadder {
            signed_bytes,
            signature: underlying,
            rungs,
        }),
    })
}

fn cshake128(customization: &[u8], chunks: &[&[u8]]) -> [u8; HASH_LEN] {
    let mut hasher = CShake128::from_core(CShake128Core::new(customization));
    for chunk in chunks {
        hasher.update(chunk);
    }
    let mut hash = [0; HASH_LEN];
    hasher.finalize_xof().read(&mut hash);
    hash
}

fn hash_leaf(message: &[u8], path: &Path<'_>) -> [u8; HASH_LEN] {
    cshake128(
        b"MTLLEAF",
        &[
            &path.sid,
            &path.randomizer,
            &path.leaf_index.to_be_bytes(),
            &[0],
            message,
        ],
    )
}

fn hash_internal(
    sid: &[u8; SID_LEN],
    left: u64,
    right: u64,
    left_hash: &[u8; HASH_LEN],
    right_hash: &[u8; HASH_LEN],
) -> [u8; HASH_LEN] {
    cshake128(
        b"MTLINT",
        &[
            sid,
            &left.to_be_bytes(),
            &right.to_be_bytes(),
            left_hash,
            right_hash,
        ],
    )
}

fn path_hashes(message: &[u8], path: &Path<'_>) -> ProtoResult<Vec<[u8; HASH_LEN]>> {
    let mut hashes = Vec::with_capacity(path.siblings.len() / HASH_LEN + 1);
    hashes.push(hash_leaf(message, path));
    let (siblings, remainder) = path.siblings.as_chunks::<HASH_LEN>();
    if !remainder.is_empty() {
        return Err(invalid_signature());
    }
    for (level, sibling) in siblings.iter().enumerate() {
        let width = 1u128 << (level + 1);
        let left = (u128::from(path.leaf_index) / width) * width;
        let right = left + width - 1;
        let midpoint = left + width / 2;
        let current = hashes.last().ok_or_else(invalid_signature)?;
        let next = if u128::from(path.leaf_index) < midpoint {
            hash_internal(&path.sid, left as u64, right as u64, current, sibling)
        } else {
            hash_internal(&path.sid, left as u64, right as u64, sibling, current)
        };
        hashes.push(next);
    }
    Ok(hashes)
}

fn matches_rung(path: &Path<'_>, hashes: &[[u8; HASH_LEN]], rungs: &[Rung]) -> bool {
    rungs.iter().any(|rung| {
        if !(rung.left <= path.leaf_index && path.leaf_index <= rung.right) {
            return false;
        }
        let width = u128::from(rung.right) - u128::from(rung.left) + 1;
        let depth = width.trailing_zeros() as usize;
        hashes.get(depth) == Some(&rung.hash)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        dnssec::{
            rdata::{sig::SigInput, DNSKEY, RRSIG},
            Algorithm, PublicKeyBuf, Verifier, TBS,
        },
        rr::{DNSClass, Name, RData, Record, RecordType, SerialNumber},
    };
    use core::net::Ipv4Addr;
    use ml_dsa::{signature::Signer as _, Keypair as _, Seed, SigningKey};

    const MESSAGE: &[u8] = b"MTL DNSSEC synthetic RRset";
    const SID: [u8; SID_LEN] = [0x11; SID_LEN];
    const RANDOMIZER: [u8; HASH_LEN] = [0x22; HASH_LEN];
    const LEAF_ZERO: [u8; HASH_LEN] = [
        0x6f, 0xfb, 0x37, 0x98, 0x17, 0x99, 0x8a, 0xfb, 0xcd, 0xfd, 0x13, 0x16, 0xeb, 0x23, 0x4c,
        0xcd,
    ];
    const LEAF_ONE: [u8; HASH_LEN] = [
        0x16, 0x39, 0xcd, 0xbc, 0xc6, 0x6b, 0x8e, 0x35, 0xb9, 0x8f, 0xe0, 0x4f, 0x50, 0x87, 0x99,
        0xcd,
    ];
    const ROOT: [u8; HASH_LEN] = [
        0x00, 0xb4, 0x00, 0x3c, 0x29, 0xe8, 0x97, 0xad, 0x42, 0xe7, 0xe0, 0x91, 0x2b, 0xc4, 0x27,
        0x49,
    ];

    fn condensed() -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0u16.to_be_bytes());
        bytes.extend_from_slice(&SID);
        bytes.extend_from_slice(&RANDOMIZER);
        bytes.extend_from_slice(&0u64.to_be_bytes());
        bytes.extend_from_slice(&0u64.to_be_bytes());
        bytes.extend_from_slice(&1u64.to_be_bytes());
        bytes.extend_from_slice(&1u16.to_be_bytes());
        bytes.extend_from_slice(&LEAF_ONE);
        bytes
    }

    fn full(signing_key: &SigningKey<MlDsa44>) -> Vec<u8> {
        let mut bytes = condensed();
        let mut signed = Vec::new();
        signed.extend_from_slice(&0u16.to_be_bytes());
        signed.extend_from_slice(&SID);
        signed.extend_from_slice(&1u16.to_be_bytes());
        signed.extend_from_slice(&0u64.to_be_bytes());
        signed.extend_from_slice(&1u64.to_be_bytes());
        signed.extend_from_slice(&ROOT);
        let signature = signing_key.sign(&signed).encode();
        bytes.extend_from_slice(&signed);
        bytes.extend_from_slice(&(signature.len() as u32).to_be_bytes());
        bytes.extend_from_slice(signature.as_slice());
        bytes
    }

    #[test]
    fn cshake_hashes_match_independent_vectors() {
        // Generated with PyCryptodome 3.23.0 cSHAKE128, not with this verifier.
        let path = Path {
            sid: SID,
            randomizer: RANDOMIZER,
            leaf_index: 0,
            siblings: &[],
        };
        assert_eq!(hash_leaf(MESSAGE, &path), LEAF_ZERO);
        let path_one = Path {
            leaf_index: 1,
            ..path
        };
        assert_eq!(hash_leaf(MESSAGE, &path_one), LEAF_ONE);
        assert_eq!(hash_internal(&SID, 0, 1, &LEAF_ZERO, &LEAF_ONE), ROOT);
    }

    #[test]
    fn full_signature_authenticates_condensed_proof_with_same_key() {
        let signing_key = SigningKey::<MlDsa44>::from_seed(&Seed::from([0x42; 32]));
        let key = signing_key.verifying_key();
        let public_key = key.encode();
        let full = full(&signing_key);
        let condensed = condensed();
        let cache = Mutex::new(LadderCache::default());

        assert!(
            verify_with_cache(MESSAGE, &condensed, public_key.as_slice(), &key, &cache).is_err()
        );
        verify_with_cache(MESSAGE, &full, public_key.as_slice(), &key, &cache).unwrap();
        verify_with_cache(MESSAGE, &condensed, public_key.as_slice(), &key, &cache).unwrap();
        assert!(verify_with_cache(
            b"wrong RRset",
            &condensed,
            public_key.as_slice(),
            &key,
            &cache
        )
        .is_err());

        let other_key = SigningKey::<MlDsa44>::from_seed(&Seed::from([0x43; 32]));
        let other_verifying = other_key.verifying_key();
        let other_public = other_verifying.encode();
        assert!(verify_with_cache(
            MESSAGE,
            &condensed,
            other_public.as_slice(),
            &other_verifying,
            &cache,
        )
        .is_err());
        assert!(verify_with_cache(
            MESSAGE,
            &full,
            other_public.as_slice(),
            &other_verifying,
            &cache,
        )
        .is_err());
    }

    #[test]
    fn malformed_or_corrupted_signatures_fail_closed() {
        let signing_key = SigningKey::<MlDsa44>::from_seed(&Seed::from([0x42; 32]));
        let key = signing_key.verifying_key();
        let public_key = key.encode();
        let full = full(&signing_key);
        let cache = Mutex::new(LadderCache::default());
        for offset in [0, 1, 50, 66, 75, 76, 80, 107, full.len() - 1] {
            let mut corrupted = full.clone();
            corrupted[offset] ^= 1;
            assert!(
                verify_with_cache(MESSAGE, &corrupted, public_key.as_slice(), &key, &cache,)
                    .is_err(),
                "accepted mutation at {offset}"
            );
        }
        assert!(parse(&full[..full.len() - 1]).is_err());
        let mut trailing = full;
        trailing.push(0);
        assert!(parse(&trailing).is_err());
    }

    #[test]
    fn dnskey_verifies_canonical_rrset_and_rejects_changed_record() {
        let signing_key = SigningKey::<MlDsa44>::from_seed(&Seed::from([0x44; 32]));
        let public_key = signing_key.verifying_key().encode().to_vec();
        let dnskey = DNSKEY::new(
            true,
            false,
            false,
            PublicKeyBuf::new(public_key, Algorithm::MTLMLDSA44),
        );
        let name = Name::from_ascii("www.mtl.example.").unwrap();
        let record = Record::from_rdata(
            name.clone(),
            60,
            RData::A(Ipv4Addr::new(192, 0, 2, 19).into()),
        );
        let input = SigInput {
            type_covered: RecordType::A,
            algorithm: Algorithm::MTLMLDSA44,
            num_labels: name.num_labels(),
            original_ttl: 60,
            sig_expiration: SerialNumber(4_000_000_000),
            sig_inception: SerialNumber(1),
            key_tag: dnskey.calculate_key_tag().unwrap(),
            signer_name: Name::from_ascii("mtl.example.").unwrap(),
        };
        let tbs = TBS::from_input(&name, DNSClass::IN, &input, core::iter::once(&record)).unwrap();
        let path = Path {
            sid: SID,
            randomizer: RANDOMIZER,
            leaf_index: 0,
            siblings: &[],
        };
        let leaf_hash = hash_leaf(tbs.as_ref(), &path);

        let mut signature = Vec::new();
        signature.extend_from_slice(&0u16.to_be_bytes());
        signature.extend_from_slice(&SID);
        signature.extend_from_slice(&RANDOMIZER);
        signature.extend_from_slice(&0u64.to_be_bytes());
        signature.extend_from_slice(&0u64.to_be_bytes());
        signature.extend_from_slice(&0u64.to_be_bytes());
        signature.extend_from_slice(&0u16.to_be_bytes());
        let mut ladder = Vec::new();
        ladder.extend_from_slice(&0u16.to_be_bytes());
        ladder.extend_from_slice(&SID);
        ladder.extend_from_slice(&1u16.to_be_bytes());
        ladder.extend_from_slice(&0u64.to_be_bytes());
        ladder.extend_from_slice(&0u64.to_be_bytes());
        ladder.extend_from_slice(&leaf_hash);
        let ladder_signature = signing_key.sign(&ladder).encode();
        signature.extend_from_slice(&ladder);
        signature.extend_from_slice(&(ladder_signature.len() as u32).to_be_bytes());
        signature.extend_from_slice(ladder_signature.as_slice());

        let rrsig = RRSIG::from_sig(input, signature);
        dnskey
            .verify_rrsig(&name, DNSClass::IN, &rrsig, core::iter::once(&record))
            .unwrap();
        let changed = Record::from_rdata(
            name.clone(),
            60,
            RData::A(Ipv4Addr::new(192, 0, 2, 20).into()),
        );
        assert!(dnskey
            .verify_rrsig(&name, DNSClass::IN, &rrsig, core::iter::once(&changed))
            .is_err());
    }
}
