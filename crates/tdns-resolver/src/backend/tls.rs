//! Native encrypted routes retain platform certificate verification under both policies.
use std::{io, sync::Arc};

use rustls::ClientConfig;
use rustls_platform_verifier::BuilderVerifierExt as _;
use tdns_transport::TlsKeyExchangePolicy;

pub(super) fn client_config(policy: TlsKeyExchangePolicy) -> io::Result<ClientConfig> {
    if policy == TlsKeyExchangePolicy::ProviderDefault {
        return hickory_net::tls::client_config().map_err(io::Error::other);
    }
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    Ok(ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .with_platform_verifier()
        .map_err(io::Error::other)?
        .with_no_client_auth())
}
