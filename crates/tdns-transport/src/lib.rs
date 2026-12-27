//! Bounded socket ingress for DNS transports.

mod admission;
mod connection_pool;
mod counters;
mod crypto;
mod doh;
mod doh3;
mod doh_client;
mod doh_pool;
mod doq;
mod doq_client;
mod dot_pool;
#[cfg(test)]
mod early_data;
mod egress;
pub mod feed;
mod ingress;
mod proxy;
mod quic;
mod tls;
mod udp_destination;

pub use admission::{
    AdmissionLimit, AdmissionRejection, AdmissionResource, AdmissionTotals, ClientAdmission,
    ClientAdmissionLimits, ClientAdmissionSnapshot, ClientPermit, ClientScope, ResourceLimits,
    acquire_client_waiter,
};
pub use connection_pool::{
    ConnectionBudget, ConnectionBudgetSnapshot, ConnectionPermit, UpstreamBudget,
    UpstreamBudgetSnapshot,
};
pub use counters::{TransportCounters, TransportEvent, record_malformed_dns, transport_counters};
pub use crypto::TlsKeyExchangePolicy;
pub use doh::{serve_doh2, serve_doh2_with_admission};
pub use doh_client::exchange_doh;
pub use doh_pool::{DohEndpoint, DohPool};
pub use doq_client::{DoqEndpoint, DoqPool, DoqTrust, exchange_doq};
pub use dot_pool::{DotEndpoint, DotPool};
pub use egress::{OutboundSources, TlsTrust, is_tls_certificate_error};
pub use ingress::{
    ClientRequest, Ingress, IngressLimits, ListenerName, Transport, bind_dns, serve_tcp,
    serve_tcp_with_admission, serve_udp, serve_udp_with_admission,
};
pub use proxy::{ProxyRule, ProxyTrust, serve_proxy_tcp, serve_proxy_udp};
pub use quic::{QuicListener, QuicProtocol};
pub use tdns_config::connection_pool::ConnectionPoolSettings;
pub use tls::{TlsIdentity, serve_dot, serve_dot_with_admission};
pub type DotStream = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;
