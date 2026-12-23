//! Bounded process-lifetime transport counters. No packet or address labels.

use std::io::{self, Write};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::Transport;

/// Events counted where the transport observes them. A request can have several
/// events; snapshots are monotonic per field, not transactions across fields.
#[derive(Clone, Copy, Debug)]
#[repr(usize)]
pub enum TransportEvent {
    Received,
    ConnectionAccepted,
    Dispatched,
    Replied,
    GlobalLimit,
    PeerLimit,
    StreamLimit,
    Malformed,
    ProxyRejected,
    ReceiveFailure,
    SourceSelectionFailure,
    SendFailure,
    HandshakeFailure,
    FrameTimeout,
    RequestTimeout,
    WriteTimeout,
    Cancelled,
    NoReply,
    InvalidReply,
    AcceptBackoff,
    TaskFailure,
    UpstreamConnectFailure,
    UpstreamSourceFailure,
    UpstreamTimeout,
    MalformedDns,
    HttpRejected,
}

impl TransportEvent {
    pub const ALL: [Self; 26] = [
        Self::Received,
        Self::ConnectionAccepted,
        Self::Dispatched,
        Self::Replied,
        Self::GlobalLimit,
        Self::PeerLimit,
        Self::StreamLimit,
        Self::Malformed,
        Self::ProxyRejected,
        Self::ReceiveFailure,
        Self::SourceSelectionFailure,
        Self::SendFailure,
        Self::HandshakeFailure,
        Self::FrameTimeout,
        Self::RequestTimeout,
        Self::WriteTimeout,
        Self::Cancelled,
        Self::NoReply,
        Self::InvalidReply,
        Self::AcceptBackoff,
        Self::TaskFailure,
        Self::UpstreamConnectFailure,
        Self::UpstreamSourceFailure,
        Self::UpstreamTimeout,
        Self::MalformedDns,
        Self::HttpRejected,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::Received => "received",
            Self::ConnectionAccepted => "connection_accepted",
            Self::Dispatched => "dispatched",
            Self::Replied => "replied",
            Self::GlobalLimit => "global_limit",
            Self::PeerLimit => "peer_limit",
            Self::StreamLimit => "stream_limit",
            Self::Malformed => "malformed",
            Self::ProxyRejected => "proxy_rejected",
            Self::ReceiveFailure => "receive_failure",
            Self::SourceSelectionFailure => "source_selection_failure",
            Self::SendFailure => "send_failure",
            Self::HandshakeFailure => "handshake_failure",
            Self::FrameTimeout => "frame_timeout",
            Self::RequestTimeout => "request_timeout",
            Self::WriteTimeout => "write_timeout",
            Self::Cancelled => "cancelled",
            Self::NoReply => "no_reply",
            Self::InvalidReply => "invalid_reply",
            Self::AcceptBackoff => "accept_backoff",
            Self::TaskFailure => "task_failure",
            Self::UpstreamConnectFailure => "upstream_connect_failure",
            Self::UpstreamSourceFailure => "upstream_source_failure",
            Self::UpstreamTimeout => "upstream_timeout",
            Self::MalformedDns => "malformed_dns",
            Self::HttpRejected => "http_rejected",
        }
    }
}

const TRANSPORTS: [Transport; 8] = [
    Transport::DnsCryptUdp,
    Transport::DnsCryptTcp,
    Transport::Udp,
    Transport::Tcp,
    Transport::Dot,
    Transport::Doh2,
    Transport::Doh3,
    Transport::Doq,
];
const EVENTS: usize = TransportEvent::ALL.len();
static COUNTERS: [[AtomicU64; EVENTS]; TRANSPORTS.len()] =
    [const { [const { AtomicU64::new(0) }; EVENTS] }; TRANSPORTS.len()];

fn index(transport: Transport) -> usize {
    match transport {
        Transport::DnsCryptUdp => 0,
        Transport::DnsCryptTcp => 1,
        Transport::Udp => 2,
        Transport::Tcp => 3,
        Transport::Dot => 4,
        Transport::Doh2 => 5,
        Transport::Doh3 => 6,
        Transport::Doq => 7,
    }
}

fn increment(counter: &AtomicU64) {
    let _ = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
        Some(n.saturating_add(1))
    });
}

pub(crate) fn record(transport: Transport, event: TransportEvent) {
    increment(&COUNTERS[index(transport)][event as usize]);
}

/// Called by the DNS decoder after a frame passed transport validation.
/// A malformed message may still receive a FORMERR response.
pub fn record_malformed_dns(transport: Transport) {
    record(transport, TransportEvent::MalformedDns);
}

/// Read-only snapshot. Zero means no event was counted since process start;
/// it does not establish that a path was exercised or an observer was complete.
pub struct TransportCounters {
    values: [[u64; EVENTS]; TRANSPORTS.len()],
}

pub fn transport_counters() -> TransportCounters {
    TransportCounters {
        values: std::array::from_fn(|t| {
            std::array::from_fn(|e| COUNTERS[t][e].load(Ordering::Relaxed))
        }),
    }
}

impl TransportCounters {
    pub fn get(&self, transport: Transport, event: TransportEvent) -> u64 {
        self.values[index(transport)][event as usize]
    }

    /// Versioned, fixed-cardinality text suitable for a local diagnostic log.
    pub fn write(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(out, "transport_counters version=1")?;
        for transport in TRANSPORTS {
            for event in TransportEvent::ALL {
                writeln!(
                    out,
                    "transport={transport:?} event={} count={}",
                    event.name(),
                    self.get(transport, event)
                )?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn s03_transport_counters_001_saturates_without_reset_or_wrap() {
        let counter = AtomicU64::new(u64::MAX - 1);
        increment(&counter);
        assert_eq!(counter.load(Ordering::Relaxed), u64::MAX);
        increment(&counter);
        assert_eq!(counter.load(Ordering::Relaxed), u64::MAX);
    }

    #[test]
    fn s03_transport_counters_001_snapshot_has_unique_bounded_fields() {
        let mut output = Vec::new();
        transport_counters().write(&mut output).unwrap();
        let output = String::from_utf8(output).unwrap();
        let lines: Vec<_> = output.lines().collect();
        assert_eq!(lines[0], "transport_counters version=1");
        assert_eq!(lines.len(), 1 + TRANSPORTS.len() * EVENTS);
        let names: std::collections::BTreeSet<_> = TransportEvent::ALL
            .map(TransportEvent::name)
            .into_iter()
            .collect();
        assert_eq!(names.len(), EVENTS);
    }
}
