//! Bounded socket ingress for DNS transports.

mod doh;
mod doh3;
mod doq;
#[cfg(test)]
mod early_data;
mod egress;
pub mod feed;
mod ingress;
mod proxy;
mod quic;
mod tls;

pub use doh::serve_doh2;
pub use egress::OutboundSources;
pub use ingress::{
    ClientRequest, Ingress, IngressLimits, ListenerName, Transport, bind_dns, serve_tcp, serve_udp,
};
pub use proxy::{ProxyRule, ProxyTrust, serve_proxy_tcp, serve_proxy_udp};
pub use quic::{QuicListener, QuicProtocol};
pub use tls::{TlsIdentity, serve_dot};
