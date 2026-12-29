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
use std::sync::Mutex;

use crate::{
    dnssec::{rdata::RRSIG, Algorithm},
    error::ProtoResult,
    ProtoError,
};

const SID_LEN: usize = 32;
const HASH_LEN: usize = 16;
const ML_DSA_44_SIGNATURE_LEN: usize = 2420;
const MAX_TREE_DEPTH: usize = 64;
const MAX_CACHED_LADDERS: usize = 64;
const MAX_CACHED_BYTES: usize = 1024 * 1024;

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
    encoded: &'a [u8],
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
    ladder: CachedLadder,
}

#[derive(Clone)]
struct CachedLadder {
    rungs: Arc<[Rung]>,
    encoded: Arc<[u8]>,
}

impl CacheEntry {
    fn bytes(&self) -> usize {
        self.public_key.len()
            + self.ladder.encoded.len()
            + self.ladder.rungs.len() * size_of::<Rung>()
    }
}

#[derive(Default)]
struct LadderCache {
    entries: VecDeque<CacheEntry>,
}

impl LadderCache {
    fn matching(&self, public_key: &[u8], sid: &[u8; SID_LEN]) -> Vec<CachedLadder> {
        self.entries
            .iter()
            .filter(|entry| entry.public_key == public_key && &entry.sid == sid)
            .map(|entry| entry.ladder.clone())
            .collect()
    }

    fn insert(&mut self, public_key: &[u8], sid: [u8; SID_LEN], ladder: SignedLadder<'_>) {
        if let Some(position) = self.entries.iter().position(|entry| {
            entry.public_key == public_key
                && entry.sid == sid
                && entry.ladder.encoded.as_ref() == ladder.encoded
        }) {
            self.entries.remove(position);
        }
        let incoming =
            public_key.len() + ladder.encoded.len() + ladder.rungs.len() * size_of::<Rung>();
        let mut bytes: usize = self.entries.iter().map(CacheEntry::bytes).sum();
        while self.entries.len() >= MAX_CACHED_LADDERS || bytes + incoming > MAX_CACHED_BYTES {
            let Some(entry) = self.entries.pop_front() else {
                break;
            };
            bytes -= entry.bytes();
        }
        self.entries.push_back(CacheEntry {
            public_key: public_key.to_vec(),
            sid,
            ladder: CachedLadder {
                rungs: ladder.rungs.into(),
                encoded: ladder.encoded.into(),
            },
        });
    }
}

/// Bounded cryptographic memoization owned by one validating resolver context.
///
/// This caches verification under exact public-key bytes. It does not authenticate
/// a DNSKEY, extend an RRSIG lifetime, or grant a DNSSEC verdict. Callers must still
/// check the current DNSKEY chain, signature metadata and expiration on every use.
#[derive(Default)]
pub struct MtlLadderCache(Mutex<LadderCache>);

/// Best-effort occupancy and limits for cached authenticated MTL ladders.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MtlLadderCacheSnapshot {
    /// Retained ladder entries, or `None` if the cache lock was busy.
    pub entries: Option<usize>,
    /// Bytes charged to retained ladder entries, or `None` if the lock was busy.
    pub retained_bytes: Option<usize>,
    /// Maximum retained ladder entries.
    pub entry_capacity: usize,
    /// Maximum charged bytes for retained ladder entries.
    pub byte_capacity: usize,
}

/// Whether this encoding contains a well-formed signed ladder.
pub fn mtl_has_signed_ladder(signature: &[u8]) -> bool {
    mtl_signed_ladder(signature).is_some()
}

/// Split a structurally valid full signature into its condensed path and signed ladder.
/// The caller is responsible for authenticating the RRSIG before using either part.
pub fn mtl_signed_ladder(signature: &[u8]) -> Option<(&[u8], &[u8])> {
    let ladder = parse(signature).ok()?.ladder?.encoded;
    Some((&signature[..signature.len() - ladder.len()], ladder))
}

impl MtlLadderCache {
    /// Sample retained ladder entries and charged bytes without waiting.
    pub fn snapshot(&self) -> MtlLadderCacheSnapshot {
        match self.0.try_lock() {
            Ok(cache) => MtlLadderCacheSnapshot {
                entries: Some(cache.entries.len()),
                retained_bytes: Some(cache.entries.iter().map(CacheEntry::bytes).sum()),
                entry_capacity: MAX_CACHED_LADDERS,
                byte_capacity: MAX_CACHED_BYTES,
            },
            Err(_) => MtlLadderCacheSnapshot {
                entries: None,
                retained_bytes: None,
                entry_capacity: MAX_CACHED_LADDERS,
                byte_capacity: MAX_CACHED_BYTES,
            },
        }
    }

    /// Verify a signature, using matching full signatures from this response when
    /// the signature is condensed. Return a complete signature for downstream
    /// caching and serving when a condensed proof is successfully authenticated.
    pub fn verify(
        &self,
        message: &[u8],
        signature: &RRSIG,
        public_key: &[u8],
        response_ladders: &[RRSIG],
    ) -> ProtoResult<Option<Vec<u8>>> {
        if signature.input().algorithm != Algorithm::MTLMLDSA44 {
            return Err(invalid_signature());
        }
        let key = MlDsaVerifyingKey::<MlDsa44>::decode(
            public_key.try_into().map_err(|_| invalid_signature())?,
        );
        let parsed = parse(signature.sig())?;
        let cached = verify_with_cache(message, signature.sig(), public_key, &key, &self.0);
        if parsed.ladder.is_some() || cached.is_ok() {
            return cached;
        }
        // A ladder may appear in a different RRset or section. Its signature is
        // checked with this authenticated DNSKEY before it enters the cache.
        for source in response_ladders.iter().take(MAX_CACHED_LADDERS) {
            if source.input().algorithm != Algorithm::MTLMLDSA44
                || source.input().signer_name != signature.input().signer_name
                || source.input().key_tag != signature.input().key_tag
            {
                continue;
            }
            let Ok(source) = parse(source.sig()) else {
                continue;
            };
            if source.path.sid != parsed.path.sid {
                continue;
            }
            let Some(ladder) = source.ladder else {
                continue;
            };
            let mut complete = signature.sig().to_vec();
            complete.extend_from_slice(ladder.encoded);
            if verify_with_cache(message, &complete, public_key, &key, &self.0).is_ok() {
                return Ok(Some(complete));
            }
        }
        Err(invalid_signature())
    }
}

pub(super) fn verify(
    message: &[u8],
    signature: &[u8],
    public_key: &[u8],
    key: &MlDsaVerifyingKey<MlDsa44>,
) -> ProtoResult<()> {
    // Raw public-key verification is stateless. Condensed signatures require an
    // explicit resolver context, never state inherited from an unrelated caller.
    verify_with_cache(
        message,
        signature,
        public_key,
        key,
        &Mutex::new(LadderCache::default()),
    )
    .map(|_| ())
}

fn verify_with_cache(
    message: &[u8],
    signature: &[u8],
    public_key: &[u8],
    key: &MlDsaVerifyingKey<MlDsa44>,
    cache: &Mutex<LadderCache>,
) -> ProtoResult<Option<Vec<u8>>> {
    let parsed = parse(signature)?;
    let hashes = path_hashes(message, &parsed.path)?;

    if let Some(ladder) = parsed.ladder {
        if !matches_rung(&parsed.path, &hashes, &ladder.rungs) {
            return Err(invalid_signature());
        }
        let already_verified = cache
            .lock()
            .map_err(|_| invalid_signature())?
            .matching(public_key, &parsed.path.sid)
            .iter()
            .any(|cached| cached.encoded.as_ref() == ladder.encoded);
        if !already_verified {
            let underlying = MlDsaSignature::<MlDsa44>::try_from(ladder.signature)
                .map_err(|_| invalid_signature())?;
            key.verify(ladder.signed_bytes, &underlying)
                .map_err(|_| invalid_signature())?;
            cache.lock().map_err(|_| invalid_signature())?.insert(
                public_key,
                parsed.path.sid,
                ladder,
            );
        }
        return Ok(None);
    }

    let candidates = cache
        .lock()
        .map_err(|_| invalid_signature())?
        .matching(public_key, &parsed.path.sid);
    for cached in candidates {
        if matches_rung(&parsed.path, &hashes, &cached.rungs) {
            let mut complete = signature.to_vec();
            complete.extend_from_slice(&cached.encoded);
            return Ok(Some(complete));
        }
    }
    Err(invalid_signature())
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
    if signature.len() > usize::from(u16::MAX) {
        return Err(invalid_signature());
    }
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
    // The draft permits strategies with more rungs than the binary tree depth.
    // Validate the encoded length before allocating, within DNS's RDATA bound.
    if rung_count == 0
        || signature.len().saturating_sub(offset)
            != rung_count * (16 + HASH_LEN) + 4 + ML_DSA_44_SIGNATURE_LEN
    {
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
            encoded: &signature[ladder_start..],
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
            Algorithm, PublicKey, PublicKeyBuf, Verifier, TBS,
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
    fn verisign_draft07_full_and_condensed_vectors() {
        use data_encoding::HEXLOWER;

        let mut lines = include_str!("testdata/mtl_verisign_draft07.txt")
            .lines()
            .filter(|line| !line.starts_with('#'));
        let public = HEXLOWER.decode(lines.next().unwrap().as_bytes()).unwrap();
        let message = HEXLOWER.decode(lines.next().unwrap().as_bytes()).unwrap();
        let full = HEXLOWER.decode(lines.next().unwrap().as_bytes()).unwrap();
        let condensed = HEXLOWER.decode(lines.next().unwrap().as_bytes()).unwrap();
        assert!(lines.next().is_none());
        assert_eq!(public.len(), 1312);
        assert_eq!(full.len(), 2808);
        assert_eq!(condensed.len(), 156);
        let key = MlDsaVerifyingKey::<MlDsa44>::decode(public.as_slice().try_into().unwrap());
        let cache = Mutex::new(LadderCache::default());
        assert!(verify_with_cache(&message, &condensed, &public, &key, &cache).is_err());
        verify_with_cache(&message, &full, &public, &key, &cache).unwrap();
        verify_with_cache(&message, &condensed, &public, &key, &cache).unwrap();
        let mut changed = message;
        changed[0] ^= 1;
        assert!(verify_with_cache(&changed, &condensed, &public, &key, &cache).is_err());
    }

    fn signature_input() -> SigInput {
        SigInput {
            type_covered: RecordType::A,
            algorithm: Algorithm::MTLMLDSA44,
            num_labels: 3,
            original_ttl: 60,
            sig_expiration: SerialNumber(4_000_000_000),
            sig_inception: SerialNumber(1),
            key_tag: 1234,
            signer_name: Name::from_ascii("mtl.example.").unwrap(),
        }
    }

    #[test]
    fn response_ladders_are_order_independent_and_contexts_do_not_share_state() {
        let signing = SigningKey::<MlDsa44>::from_seed(&Seed::from([0x42; 32]));
        let public = signing.verifying_key().encode();
        let full = RRSIG::from_sig(signature_input(), full(&signing));
        let condensed = RRSIG::from_sig(signature_input(), condensed());
        let cache = MtlLadderCache::default();
        assert!(cache.verify(MESSAGE, &condensed, &public, &[]).is_err());

        let mut bad_ladder = full.sig().to_vec();
        *bad_ladder.last_mut().unwrap() ^= 1;
        let bad = RRSIG::from_sig(signature_input(), bad_ladder);
        let expanded = cache
            .verify(MESSAGE, &condensed, &public, &[bad.clone(), full.clone()])
            .unwrap()
            .unwrap();
        assert_eq!(expanded, full.sig());
        // A corrupt full signature is not excused by an already cached good one.
        assert!(cache
            .verify(MESSAGE, &bad, &public, core::slice::from_ref(&full))
            .is_err());
        assert_eq!(
            cache
                .verify(MESSAGE, &condensed, &public, &[])
                .unwrap()
                .unwrap(),
            full.sig()
        );
        assert!(MtlLadderCache::default()
            .verify(MESSAGE, &condensed, &public, &[])
            .is_err());

        let mut wrong_signer = full.input().clone();
        wrong_signer.signer_name = Name::from_ascii("other.example.").unwrap();
        let wrong_signer = RRSIG::from_sig(wrong_signer, full.sig().to_vec());
        assert!(MtlLadderCache::default()
            .verify(MESSAGE, &condensed, &public, &[wrong_signer])
            .is_err());
        let key = PublicKeyBuf::new(public.to_vec(), Algorithm::MTLMLDSA44);
        key.verify(MESSAGE, full.sig()).unwrap();
        assert!(key.verify(MESSAGE, condensed.sig()).is_err());
    }

    #[test]
    fn cache_snapshot_is_nonblocking_and_reports_charged_residency() {
        let cache = MtlLadderCache::default();
        let empty = cache.snapshot();
        assert_eq!(empty.entries, Some(0));
        assert_eq!(empty.retained_bytes, Some(0));
        assert_eq!(empty.entry_capacity, MAX_CACHED_LADDERS);
        assert_eq!(empty.byte_capacity, MAX_CACHED_BYTES);

        let signing = SigningKey::<MlDsa44>::from_seed(&Seed::from([0x42; 32]));
        let public = signing.verifying_key().encode();
        let full = RRSIG::from_sig(signature_input(), full(&signing));
        cache.verify(MESSAGE, &full, &public, &[]).unwrap();
        let resident = cache.snapshot();
        assert_eq!(resident.entries, Some(1));
        assert!(resident.retained_bytes.is_some_and(|bytes| bytes > 0));
        assert!(resident.retained_bytes.unwrap() <= resident.byte_capacity);

        let _guard = cache.0.lock().unwrap();
        let busy = cache.snapshot();
        assert_eq!(busy.entries, None);
        assert_eq!(busy.retained_bytes, None);
        assert_eq!(busy.entry_capacity, MAX_CACHED_LADDERS);
        assert_eq!(busy.byte_capacity, MAX_CACHED_BYTES);
    }

    #[test]
    fn ladder_cache_eviction_keeps_memory_bounded() {
        let cache = MtlLadderCache::default();
        let condensed = RRSIG::from_sig(signature_input(), condensed());
        let mut public_keys = Vec::new();
        for seed in 0..=MAX_CACHED_LADDERS {
            let signing = SigningKey::<MlDsa44>::from_seed(&Seed::from([seed as u8; 32]));
            let public = signing.verifying_key().encode();
            let full = RRSIG::from_sig(signature_input(), full(&signing));
            cache.verify(MESSAGE, &full, &public, &[]).unwrap();
            public_keys.push(public);
        }
        assert_eq!(cache.0.lock().unwrap().entries.len(), MAX_CACHED_LADDERS);
        assert!(cache
            .verify(MESSAGE, &condensed, &public_keys[0], &[])
            .is_err());
        cache
            .verify(MESSAGE, &condensed, public_keys.last().unwrap(), &[])
            .unwrap();
    }

    #[test]
    fn large_ladders_obey_byte_budget_without_assuming_binary_rung_count() {
        // A valid alternate rung strategy has one two-leaf rung and 255 disjoint
        // singleton rungs. The draft's rung count is not capped at tree depth.
        let mut ladder = Vec::new();
        ladder.extend_from_slice(&0u16.to_be_bytes());
        ladder.extend_from_slice(&SID);
        ladder.extend_from_slice(&256u16.to_be_bytes());
        ladder.extend_from_slice(&0u64.to_be_bytes());
        ladder.extend_from_slice(&1u64.to_be_bytes());
        ladder.extend_from_slice(&ROOT);
        for index in 2u64..257 {
            let path = Path {
                sid: SID,
                randomizer: RANDOMIZER,
                leaf_index: index,
                siblings: &[],
            };
            ladder.extend_from_slice(&index.to_be_bytes());
            ladder.extend_from_slice(&index.to_be_bytes());
            ladder.extend_from_slice(&hash_leaf(MESSAGE, &path));
        }
        let cache = MtlLadderCache::default();
        for seed in 0..MAX_CACHED_LADDERS {
            let signing = SigningKey::<MlDsa44>::from_seed(&Seed::from([seed as u8; 32]));
            let mut signature = condensed();
            let underlying = signing.sign(&ladder).encode();
            signature.extend_from_slice(&ladder);
            signature.extend_from_slice(&(underlying.len() as u32).to_be_bytes());
            signature.extend_from_slice(&underlying);
            cache
                .verify(
                    MESSAGE,
                    &RRSIG::from_sig(signature_input(), signature),
                    &signing.verifying_key().encode(),
                    &[],
                )
                .unwrap();
        }
        let cache = cache.0.lock().unwrap();
        assert!(cache.entries.len() < MAX_CACHED_LADDERS);
        assert!(cache.entries.iter().map(CacheEntry::bytes).sum::<usize>() <= MAX_CACHED_BYTES);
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
