//! Bounded socket ingress for DNS transports.

mod ingress;

pub use ingress::{ClientRequest, Ingress, IngressLimits, Transport, serve_tcp, serve_udp};
