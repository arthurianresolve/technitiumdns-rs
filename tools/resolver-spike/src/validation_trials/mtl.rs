//! Synthetic singleton-tree signer for algorithm-19 daemon route fixtures.
//!
//! This is development-only test data, not a production signer. The independent
//! VeriSign draft-07 vectors in hickory-proto supply the wire-format oracle.

use ml_dsa::{MlDsa44, SigningKey, signature::Signer as _};
use sha3::{
    CShake128, CShake128Core, Digest, Sha3_256,
    digest::{ExtendableOutput, Update, XofReader},
};

pub(super) fn full_signature(key: &SigningKey<MlDsa44>, message: &[u8]) -> Vec<u8> {
    // Each distinct fixture message gets a distinct synthetic tree identifier.
    let sid = Sha3_256::digest(message);
    let randomizer = [0x35; 16];
    let mut hash = CShake128::from_core(CShake128Core::new(b"MTLLEAF"));
    for part in [
        sid.as_slice(),
        &randomizer,
        &0u64.to_be_bytes(),
        &[0],
        message,
    ] {
        Update::update(&mut hash, part);
    }
    let mut leaf = [0; 16];
    hash.finalize_xof().read(&mut leaf);

    let mut signature = Vec::new();
    signature.extend_from_slice(&0u16.to_be_bytes());
    signature.extend_from_slice(&sid);
    signature.extend_from_slice(&randomizer);
    // Leaf index, target left/right indices, and sibling count are all zero.
    signature.extend_from_slice(&[0; 26]);

    let mut ladder = Vec::new();
    ladder.extend_from_slice(&0u16.to_be_bytes());
    ladder.extend_from_slice(&sid);
    ladder.extend_from_slice(&1u16.to_be_bytes());
    ladder.extend_from_slice(&[0; 16]);
    ladder.extend_from_slice(&leaf);
    let underlying = key.sign(&ladder).encode();
    signature.extend_from_slice(&ladder);
    signature.extend_from_slice(&(underlying.len() as u32).to_be_bytes());
    signature.extend_from_slice(&underlying);
    signature
}
