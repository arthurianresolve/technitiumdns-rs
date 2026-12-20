use std::io;

use rustls::crypto::CryptoProvider;

/// Selects key-exchange behavior for TLS transports using the AWS-LC provider.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TlsKeyExchangePolicy {
    /// Use the provider's default groups, which currently prefer X25519MLKEM768
    /// and retain classical groups for interoperability.
    #[default]
    ProviderDefault,
    /// Offer only X25519MLKEM768. Handshakes fail if the peer cannot negotiate it.
    RequireHybrid,
}

pub(crate) fn aws_lc_provider(policy: TlsKeyExchangePolicy) -> io::Result<CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if policy == TlsKeyExchangePolicy::RequireHybrid {
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    }
    Ok(provider)
}

pub(crate) fn trust_digest(pem: &[u8], policy: TlsKeyExchangePolicy) -> [u8; 32] {
    use sha2::{Digest, Sha256};

    let mut digest = Sha256::new();
    digest.update(pem);
    if policy == TlsKeyExchangePolicy::RequireHybrid {
        digest.update(b"\0tls-key-exchange:require-hybrid");
    }
    digest.finalize().into()
}

#[cfg(test)]
mod tests {
    use sha2::Digest;

    use super::*;

    #[test]
    fn require_hybrid_restricts_provider_and_partitions_trust_identity() {
        let default = aws_lc_provider(TlsKeyExchangePolicy::ProviderDefault).unwrap();
        let required = aws_lc_provider(TlsKeyExchangePolicy::RequireHybrid).unwrap();
        assert_eq!(
            default.kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );
        assert_eq!(required.kx_groups.len(), 1);
        assert_eq!(
            required.kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );

        let pem = b"synthetic CA identity";
        assert_eq!(
            trust_digest(pem, TlsKeyExchangePolicy::ProviderDefault),
            <[u8; 32]>::from(sha2::Sha256::digest(pem))
        );
        assert_ne!(
            trust_digest(pem, TlsKeyExchangePolicy::ProviderDefault),
            trust_digest(pem, TlsKeyExchangePolicy::RequireHybrid)
        );
    }
}
