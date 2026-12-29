//! Bounded client ownership shared by encrypted listeners and resolver callers.
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};

/// Global and per-client capacity for one admitted resource.
///
/// Both limits must be nonzero, and the per-client limit cannot exceed the
/// global limit. Values above 16,384 are rejected to keep admission state
/// bounded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResourceLimits {
    total: NonZeroUsize,
    per_client: NonZeroUsize,
}
impl ResourceLimits {
    /// Create limits with `total` global slots and `per_client` slots per peer.
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] if either value is zero, the
    /// per-client limit exceeds the global limit, or the global limit exceeds
    /// 16,384.
    pub fn new(total: usize, per_client: usize) -> io::Result<Self> {
        if !(1..=16384).contains(&total) || per_client == 0 || per_client > total {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "client admission requires 1..=16384 total slots and 1..=total per client",
            ));
        }
        Ok(Self {
            total: NonZeroUsize::new(total).unwrap(),
            per_client: NonZeroUsize::new(per_client).unwrap(),
        })
    }
    /// Return the maximum number of resources held globally.
    pub fn total(self) -> usize {
        self.total.get()
    }
    /// Return the maximum number of resources held by one client peer.
    pub fn per_client(self) -> usize {
        self.per_client.get()
    }
}

/// Capacity limits for encrypted connections, streams, and resolver waiters.
///
/// Each resource has independent global and per-client accounting. The default
/// limits are 128 total connections, streams, and waiters, with per-client
/// limits of 16 connections, 16 streams, and 8 waiters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClientAdmissionLimits {
    /// Concurrent encrypted connections.
    pub connections: ResourceLimits,
    /// Concurrent encrypted request streams.
    pub streams: ResourceLimits,
    /// Resolver callers associated with an admitted encrypted client.
    pub resolver_waiters: ResourceLimits,
}
impl Default for ClientAdmissionLimits {
    fn default() -> Self {
        Self {
            connections: ResourceLimits::new(128, 16).unwrap(),
            streams: ResourceLimits::new(128, 16).unwrap(),
            resolver_waiters: ResourceLimits::new(128, 8).unwrap(),
        }
    }
}

/// Kind of resource whose capacity was requested or exceeded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionResource {
    /// An encrypted client connection.
    Connection,
    /// A request stream or datagram operation.
    Stream,
    /// A resolver caller waiting on shared work.
    ResolverWaiter,
}
impl AdmissionResource {
    fn index(self) -> usize {
        match self {
            Self::Connection => 0,
            Self::Stream => 1,
            Self::ResolverWaiter => 2,
        }
    }
}
/// Scope at which an admission request exceeded its configured limit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionLimit {
    /// The resource's global active count reached its total limit.
    Global,
    /// The peer's active count reached its per-client limit.
    Client,
}
/// Reason an admission request was rejected.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AdmissionRejection {
    /// Resource that could not be admitted.
    pub resource: AdmissionResource,
    /// Global or per-client limit that was reached.
    pub limit: AdmissionLimit,
}

impl AdmissionRejection {
    pub(crate) fn event(self) -> crate::TransportEvent {
        match (self.resource, self.limit) {
            (_, AdmissionLimit::Global) => crate::TransportEvent::GlobalLimit,
            (AdmissionResource::Stream, AdmissionLimit::Client) => {
                crate::TransportEvent::StreamLimit
            }
            _ => crate::TransportEvent::PeerLimit,
        }
    }
}

/// Active ownership and cumulative admission outcomes for one resource.
///
/// `active` is the current number of held permits. The other fields are
/// saturating totals since this [`ClientAdmission`] was created. Rejections
/// are counted here by resource and scope; they are separate from transport
/// event counters, which record observations at a particular listener.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AdmissionTotals {
    /// Number of permits currently held.
    pub active: usize,
    /// Number of successful admissions.
    pub admitted: u64,
    /// Number of requests rejected by the global limit.
    pub rejected_global: u64,
    /// Number of requests rejected by the per-client limit.
    pub rejected_client: u64,
}
/// Point-in-time client admission ownership and rejection totals.
///
/// The snapshot contains no client addresses. `registered_clients` counts
/// peers that currently hold at least one connection, stream, or resolver
/// waiter. This is a separate accounting domain from the transport event
/// counters and resolver pool snapshots.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ClientAdmissionSnapshot {
    /// Connection ownership and admission totals.
    pub connections: AdmissionTotals,
    /// Stream ownership and admission totals.
    pub streams: AdmissionTotals,
    /// Resolver-waiter ownership and admission totals.
    pub resolver_waiters: AdmissionTotals,
    /// Peers with at least one active admission.
    pub registered_clients: usize,
}

impl ClientAdmissionSnapshot {
    /// Write the versioned text representation for local diagnostics.
    ///
    /// The output contains aggregate counts only; peer addresses are never
    /// written. Returns an error if writing to `out` fails.
    pub fn write(&self, out: &mut impl io::Write) -> io::Result<()> {
        writeln!(
            out,
            "client_admission version=1 registered_clients={}",
            self.registered_clients
        )?;
        for (resource, totals) in [
            ("connection", self.connections),
            ("stream", self.streams),
            ("resolver_waiter", self.resolver_waiters),
        ] {
            writeln!(
                out,
                "resource={resource} active={} admitted={} rejected_global={} rejected_client={}",
                totals.active, totals.admitted, totals.rejected_global, totals.rejected_client
            )?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Hash, Eq, PartialEq)]
struct ClientKey {
    address: IpAddr,
    scope: u32,
}
impl ClientKey {
    fn new(peer: SocketAddr) -> Self {
        let scope = match peer {
            SocketAddr::V6(v6) if v6.ip().is_unicast_link_local() => v6.scope_id(),
            _ => 0,
        };
        Self {
            address: peer.ip().to_canonical(),
            scope,
        }
    }
}

#[derive(Default)]
struct State {
    peers: HashMap<ClientKey, [usize; 3]>,
    totals: [AdmissionTotals; 3],
}
struct Inner {
    limits: ClientAdmissionLimits,
    state: Mutex<State>,
}

/// One owner is shared by all encrypted listeners in a daemon. Addresses are
/// used only for bounded live ownership and are absent from its public snapshot.
///
/// Clones share the same capacity and counters. A peer is identified by its
/// canonical IP address, with the IPv6 scope retained for link-local peers.
#[derive(Clone)]
pub struct ClientAdmission {
    inner: Arc<Inner>,
}
impl Default for ClientAdmission {
    fn default() -> Self {
        Self::new(ClientAdmissionLimits::default())
    }
}
impl ClientAdmission {
    /// Create an admission owner with the supplied per-resource limits.
    pub fn new(limits: ClientAdmissionLimits) -> Self {
        Self {
            inner: Arc::new(Inner {
                limits,
                state: Mutex::default(),
            }),
        }
    }
    /// Derive encrypted-resource limits from listener ingress limits.
    ///
    /// Connections and streams use the ingress total and per-peer slot limits.
    /// Resolver waiters use the same total and at most eight slots per peer.
    pub fn for_ingress(limits: crate::IngressLimits) -> io::Result<Self> {
        let total = limits.slots.get();
        let per_client = limits.slots_per_peer.get().min(total);
        Ok(Self::new(ClientAdmissionLimits {
            connections: ResourceLimits::new(total, per_client)?,
            streams: ResourceLimits::new(total, per_client)?,
            resolver_waiters: ResourceLimits::new(total, per_client.min(8))?,
        }))
    }

    /// Return the immutable limits shared by this owner and all its clones.
    pub fn limits(&self) -> ClientAdmissionLimits {
        self.inner.limits
    }
    /// Reserve one connection slot for `peer`.
    ///
    /// The returned permit releases the slot when dropped. A rejection includes
    /// the resource and the global or per-client limit that was reached.
    pub fn connection(&self, peer: SocketAddr) -> Result<ClientPermit, AdmissionRejection> {
        ClientScope {
            inner: self.inner.clone(),
            key: ClientKey::new(peer),
        }
        .reserve(AdmissionResource::Connection)
    }
    pub(crate) fn datagram(&self, peer: SocketAddr) -> Result<ClientPermit, AdmissionRejection> {
        ClientScope {
            inner: self.inner.clone(),
            key: ClientKey::new(peer),
        }
        .reserve(AdmissionResource::Stream)
    }

    /// Take a snapshot while holding the admission state lock.
    pub fn snapshot(&self) -> ClientAdmissionSnapshot {
        let state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        Self::snapshot_state(&state)
    }

    /// Return `None` when ownership is changing under the state lock. Signal
    /// reporting uses this nonblocking path so diagnostics cannot stall DNS.
    /// A poisoned registry is also unavailable because its totals may be
    /// inconsistent.
    pub fn try_snapshot(&self) -> Option<ClientAdmissionSnapshot> {
        match self.inner.state.try_lock() {
            Ok(state) => Some(Self::snapshot_state(&state)),
            // A poisoned registry may be internally inconsistent. A diagnostic
            // sample must not turn it into plausible ownership counters.
            Err(std::sync::TryLockError::Poisoned(_)) => None,
            Err(std::sync::TryLockError::WouldBlock) => None,
        }
    }

    fn snapshot_state(state: &State) -> ClientAdmissionSnapshot {
        ClientAdmissionSnapshot {
            connections: state.totals[0],
            streams: state.totals[1],
            resolver_waiters: state.totals[2],
            registered_clients: state.peers.len(),
        }
    }
}

/// Derived from a kernel peer by connection admission, never from SNI, HTTP
/// authority, query names or ECS. A scope carries peer identity only; it does
/// not own a connection reservation. Clones can outlive the permit they came
/// from, and each stream reservation is still checked against the stream limits.
#[derive(Clone)]
pub struct ClientScope {
    inner: Arc<Inner>,
    key: ClientKey,
}
impl ClientScope {
    /// Reserve one stream for this peer.
    ///
    /// The returned permit releases the stream slot when dropped.
    pub fn request(&self) -> Result<ClientPermit, AdmissionRejection> {
        self.reserve(AdmissionResource::Stream)
    }
    fn reserve(&self, resource: AdmissionResource) -> Result<ClientPermit, AdmissionRejection> {
        let limits = match resource {
            AdmissionResource::Connection => self.inner.limits.connections,
            AdmissionResource::Stream => self.inner.limits.streams,
            AdmissionResource::ResolverWaiter => self.inner.limits.resolver_waiters,
        };
        let index = resource.index();
        let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        let reason = if state.totals[index].active >= limits.total() {
            Some(AdmissionLimit::Global)
        } else if state.peers.get(&self.key).map_or(0, |counts| counts[index])
            >= limits.per_client()
        {
            Some(AdmissionLimit::Client)
        } else {
            None
        };
        if let Some(limit) = reason {
            let counter = match limit {
                AdmissionLimit::Global => &mut state.totals[index].rejected_global,
                AdmissionLimit::Client => &mut state.totals[index].rejected_client,
            };
            *counter = counter.saturating_add(1);
            return Err(AdmissionRejection { resource, limit });
        }
        state.peers.entry(self.key).or_default()[index] += 1;
        let total = &mut state.totals[index];
        total.active += 1;
        total.admitted = total.admitted.saturating_add(1);
        Ok(ClientPermit {
            scope: self.clone(),
            resource,
        })
    }
}

/// Dropping the permit releases its resource slot. Listener code owns it across
/// the admitted operation, so cancellation and shutdown release the slot when
/// that owner drops the permit. Resolver workers do not inherit client scope
/// when Tokio spawns their task.
pub struct ClientPermit {
    scope: ClientScope,
    resource: AdmissionResource,
}
impl ClientPermit {
    /// Return a clone of the peer scope associated with this permit.
    pub fn scope(&self) -> ClientScope {
        self.scope.clone()
    }
    /// Run an operation with this permit's client scope installed for its future.
    ///
    /// The permit is consumed and released when the operation completes or is
    /// cancelled.
    pub async fn run<F: Future>(self, operation: F) -> F::Output {
        let permit = self;
        permit.with_scope(operation).await
    }
    /// Run an operation with this permit's client scope installed for its future.
    ///
    /// The permit remains owned by the caller and is released when that permit
    /// is dropped. Tasks spawned by the operation do not inherit this scope.
    pub async fn with_scope<F: Future>(&self, operation: F) -> F::Output {
        CLIENT.scope(self.scope.clone(), operation).await
    }
}
impl Drop for ClientPermit {
    fn drop(&mut self) {
        let mut state = self
            .scope
            .inner
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let index = self.resource.index();
        let counts = state
            .peers
            .get_mut(&self.scope.key)
            .expect("live client admission owner");
        counts[index] -= 1;
        if *counts == [0; 3] {
            state.peers.remove(&self.scope.key);
        }
        state.totals[index].active -= 1;
    }
}

pub(crate) async fn run_request<F: Future>(
    permit: Option<ClientPermit>,
    operation: F,
) -> F::Output {
    match permit {
        Some(permit) => permit.run(operation).await,
        None => operation.await,
    }
}

tokio::task_local! { static CLIENT: ClientScope; }

/// Acquire only after the resolver's warm-cache probe, alongside its own waiter
/// admission. Shared workers have no client scope; each live caller owns its own
/// ticket. Plain listeners and existing library callers return `Ok(None)`.
///
/// Inside a scoped request, `Ok(Some(_))` owns one resolver-waiter slot and
/// `Err(_)` reports a configured admission limit. Outside a client scope, no
/// client waiter is charged and the function returns `Ok(None)`.
pub fn acquire_client_waiter() -> Result<Option<ClientPermit>, AdmissionRejection> {
    match CLIENT.try_with(|scope| scope.reserve(AdmissionResource::ResolverWaiter)) {
        Ok(result) => result.map(Some),
        Err(_) => Ok(None),
    }
}

#[cfg(test)]
mod tests;
