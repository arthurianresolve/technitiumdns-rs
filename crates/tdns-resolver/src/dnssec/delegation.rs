//! Reusable DS and DNSKEY packets admitted only after local proof validation.

use std::collections::HashMap;
use std::mem::size_of;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hickory_net::dnssec::DnssecDnsHandle;
use hickory_proto::dnssec::{Proof, rdata::RRSIG};
use hickory_proto::op::{DnsResponse, ResponseCode};
use hickory_proto::rr::{Name, RecordType};
use tdns_cache::{CacheLimits, Namespace};
use tdns_wire::datagram::Datagram;
use tokio::sync::Mutex;
use tokio::time::{Instant, timeout_at};

use super::{BoundUdpHandle, SharedValidationQueries, validated_rrset};

#[derive(Eq, Hash, PartialEq)]
struct Key {
    namespace: Namespace,
    name: String,
    kind: RecordType,
}

impl Key {
    fn new(namespace: Namespace, name: &Name, kind: RecordType) -> Self {
        Self {
            namespace,
            name: name.to_ascii().to_ascii_lowercase(),
            kind,
        }
    }
}

struct Entry {
    wire: Vec<u8>,
    stored_at: Instant,
    expires_at: Instant,
    signature_expires_at: u32,
    charge: usize,
}

#[derive(Default)]
struct State {
    entries: HashMap<Key, Entry>,
    bytes: usize,
}

impl State {
    fn purge_expired(&mut self, now: Instant) {
        let mut reclaimed = 0;
        self.entries.retain(|_, entry| {
            if entry.expires_at <= now {
                reclaimed += entry.charge;
                false
            } else {
                true
            }
        });
        self.bytes -= reclaimed;
    }
}

/// A separate bounded allocation for reusable validated delegation packets.
/// The caller's result cache has its own bounds; both limits are explicit.
pub(super) struct VerifiedDelegationCache {
    limits: CacheLimits,
    state: Mutex<State>,
}

impl VerifiedDelegationCache {
    pub(super) fn new(limits: CacheLimits) -> Self {
        Self {
            limits,
            state: Mutex::new(State::default()),
        }
    }

    pub(super) async fn get(
        &self,
        namespace: Namespace,
        name: &Name,
        kind: RecordType,
        query_wire: &[u8],
        deadline: Instant,
    ) -> Option<DnsResponse> {
        let key = Key::new(namespace, name, kind);
        let (wire, age) = {
            let mut state = timeout_at(deadline, self.state.lock()).await.ok()?;
            let now = Instant::now();
            let now_epoch = now_epoch()?;
            state.purge_expired(now);
            let entry = state.entries.get(&key)?;
            if entry.signature_expires_at <= now_epoch {
                return None;
            }
            (
                entry.wire.clone(),
                now.duration_since(entry.stored_at).as_secs(),
            )
        };
        let mut response = Datagram::decode(&wire).ok()?;
        response.age_resource_records(age);
        let mut rebound = response.encode_public().ok()?;
        rebound.get_mut(..2)?.copy_from_slice(query_wire.get(..2)?);
        let query = Datagram::decode(query_wire).ok()?;
        if !Datagram::decode(&rebound).ok()?.is_answer_to(&query) {
            return None;
        }
        DnsResponse::from_buffer(rebound).ok()
    }

    async fn contains_live(
        &self,
        namespace: Namespace,
        name: &Name,
        kind: RecordType,
        deadline: Instant,
    ) -> bool {
        let Ok(mut state) = timeout_at(deadline, self.state.lock()).await else {
            return false;
        };
        let now = Instant::now();
        let Some(now_epoch) = now_epoch() else {
            return false;
        };
        state.purge_expired(now);
        state
            .entries
            .get(&Key::new(namespace, name, kind))
            .is_some_and(|entry| entry.signature_expires_at > now_epoch)
    }

    pub(super) async fn collect(
        &self,
        namespace: Namespace,
        handle: &DnssecDnsHandle<BoundUdpHandle>,
        shared: &SharedValidationQueries,
        deadline: Instant,
    ) {
        let questions = {
            let Ok(shared) = timeout_at(deadline, shared.lock()).await else {
                return;
            };
            shared
                .keys()
                .filter_map(|wire| {
                    let query = Datagram::decode(wire).ok()?;
                    let (name, _, kind) = query.single_question()?;
                    matches!(kind, RecordType::DS | RecordType::DNSKEY)
                        .then(|| (name.clone(), kind))
                })
                .collect::<Vec<_>>()
        };
        for (name, kind) in questions {
            if deadline <= Instant::now() {
                break;
            }
            // Revalidating an aged cached packet and reinserting it would
            // restart the record TTL. Keep its original expiry instead.
            if self.contains_live(namespace, &name, kind, deadline).await {
                continue;
            }
            if let Some(response) = validated_rrset(handle, name.clone(), kind, deadline).await {
                self.insert_verified(namespace, &name, kind, &response, deadline)
                    .await;
            }
        }
    }

    async fn insert_verified(
        &self,
        namespace: Namespace,
        name: &Name,
        kind: RecordType,
        response: &DnsResponse,
        deadline: Instant,
    ) {
        if response.metadata.response_code != ResponseCode::NoError
            || !response.authorities.is_empty()
            || !response.additionals.is_empty()
        {
            return;
        }
        let mut found = false;
        let mut found_secure_signature = false;
        let mut ttl = u32::MAX;
        let mut signature_expires_at = u32::MAX;
        for record in &response.answers {
            if record.name != *name {
                return;
            }
            ttl = ttl.min(record.ttl);
            if record.record_type() == kind {
                if record.proof != Proof::Secure {
                    return;
                }
                found = true;
            } else if let Some(signature) = record.try_borrow::<RRSIG>() {
                if signature.data().input().type_covered != kind {
                    return;
                }
                if record.proof == Proof::Secure {
                    found_secure_signature = true;
                    signature_expires_at =
                        signature_expires_at.min(signature.data().input().sig_expiration.get());
                }
            } else {
                return;
            }
        }
        if !found || !found_secure_signature {
            return;
        }
        let wire = response.as_buffer().to_vec();
        let key = Key::new(namespace, name, kind);
        let Some(charge) = wire
            .len()
            .checked_mul(3)
            .and_then(|bytes| bytes.checked_add(key.name.len()))
            .and_then(|bytes| bytes.checked_add(size_of::<Key>() + size_of::<Entry>()))
        else {
            return;
        };
        if charge > self.limits.bytes.get() {
            return;
        }
        let Ok(mut state) = timeout_at(deadline, self.state.lock()).await else {
            return;
        };
        let now = Instant::now();
        let Some(now_epoch) = now_epoch() else { return };
        if signature_expires_at <= now_epoch {
            return;
        }
        ttl = ttl.min(signature_expires_at - now_epoch);
        if ttl == 0 {
            return;
        }
        let Some(expires_at) = now.checked_add(Duration::from_secs(u64::from(ttl))) else {
            return;
        };
        state.purge_expired(now);
        let old_charge = state.entries.get(&key).map_or(0, |entry| entry.charge);
        let Some(next_bytes) = state
            .bytes
            .checked_sub(old_charge)
            .and_then(|bytes| bytes.checked_add(charge))
        else {
            return;
        };
        if (old_charge == 0 && state.entries.len() >= self.limits.entries.get())
            || next_bytes > self.limits.bytes.get()
        {
            return;
        }
        state.bytes = next_bytes;
        state.entries.insert(
            key,
            Entry {
                wire,
                stored_at: now,
                expires_at,
                signature_expires_at,
                charge,
            },
        );
    }
}

fn now_epoch() -> Option<u32> {
    u32::try_from(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs()).ok()
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;

    use hickory_proto::dnssec::{
        Algorithm, DigestType,
        rdata::{DNSSECRData, DS, sig::SigInput},
    };
    use hickory_proto::op::{Message, OpCode, Query};
    use hickory_proto::rr::{RData, Record, SerialNumber};

    use super::*;

    fn namespace(view: u64) -> Namespace {
        Namespace {
            policy_view: view,
            route: 1,
            route_generation: 1,
            validation_policy: 1,
            validation_generation: 1,
            policy_generation: 1,
        }
    }

    fn signed_ds(name: &Name) -> DnsResponse {
        let mut reply = Message::response(7, OpCode::Query);
        reply.add_query(Query::query(name.clone(), RecordType::DS));
        reply.add_answer(Record::from_rdata(
            name.clone(),
            60,
            RData::DNSSEC(DNSSECRData::DS(DS::new(
                1,
                Algorithm::ED25519,
                DigestType::SHA256,
                vec![1; 32],
            ))),
        ));
        reply.add_answer(Record::from_rdata(
            name.clone(),
            60,
            RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(
                SigInput {
                    type_covered: RecordType::DS,
                    algorithm: Algorithm::ED25519,
                    num_labels: name.num_labels(),
                    original_ttl: 60,
                    sig_expiration: SerialNumber::new(now_epoch().unwrap() + 30),
                    sig_inception: SerialNumber::new(now_epoch().unwrap() - 30),
                    key_tag: 1,
                    signer_name: Name::root(),
                },
                vec![1],
            ))),
        ));
        let mut response = DnsResponse::from_buffer(reply.to_vec().unwrap()).unwrap();
        response.answers[0].proof = Proof::Secure;
        response.answers[1].proof = Proof::Secure;
        response
    }

    #[tokio::test]
    async fn s05_forward_002_verified_delegation_rebinds_id_and_is_partitioned_and_expires() {
        let name = Name::from_ascii("lab.example.com.").unwrap();
        let cache = VerifiedDelegationCache::new(CacheLimits {
            entries: NonZeroUsize::new(1).unwrap(),
            bytes: NonZeroUsize::new(4096).unwrap(),
        });
        let deadline = Instant::now() + Duration::from_secs(2);
        cache
            .insert_verified(
                namespace(1),
                &name,
                RecordType::DS,
                &signed_ds(&name),
                deadline,
            )
            .await;
        let mut query = Message::query();
        query.metadata.id = 42;
        query.add_query(Query::query(name.clone(), RecordType::DS));
        let wire = query.to_vec().unwrap();
        let reused = cache
            .get(namespace(1), &name, RecordType::DS, &wire, deadline)
            .await
            .unwrap();
        assert_eq!(reused.metadata.id, 42);
        assert_eq!(reused.answers.len(), 2);
        assert!(
            cache
                .contains_live(namespace(1), &name, RecordType::DS, deadline)
                .await
        );
        assert!(
            !cache
                .contains_live(namespace(2), &name, RecordType::DS, deadline)
                .await
        );
        assert!(
            cache
                .get(namespace(2), &name, RecordType::DS, &wire, deadline)
                .await
                .is_none()
        );
        assert!(
            cache
                .get(namespace(1), &name, RecordType::DNSKEY, &wire, deadline)
                .await
                .is_none()
        );
        let mut other_query = Message::query();
        other_query.metadata.id = 42;
        other_query.add_query(Query::query(
            Name::from_ascii("other.example.com.").unwrap(),
            RecordType::DS,
        ));
        assert!(
            cache
                .get(
                    namespace(1),
                    &name,
                    RecordType::DS,
                    &other_query.to_vec().unwrap(),
                    deadline,
                )
                .await
                .is_none()
        );
        let mut state = cache.state.lock().await;
        state
            .entries
            .get_mut(&Key::new(namespace(1), &name, RecordType::DS))
            .unwrap()
            .signature_expires_at = now_epoch().unwrap();
        drop(state);
        assert!(
            cache
                .get(namespace(1), &name, RecordType::DS, &wire, deadline)
                .await
                .is_none()
        );
        assert!(
            !cache
                .contains_live(namespace(1), &name, RecordType::DS, deadline)
                .await
        );
    }

    #[tokio::test]
    async fn s05_forward_002_unproven_or_oversized_delegation_is_not_admitted() {
        let name = Name::from_ascii("lab.example.com.").unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let cache = VerifiedDelegationCache::new(CacheLimits {
            entries: NonZeroUsize::new(1).unwrap(),
            bytes: NonZeroUsize::new(4096).unwrap(),
        });
        let mut unproven = signed_ds(&name);
        unproven.answers[1].proof = Proof::Indeterminate;
        cache
            .insert_verified(namespace(1), &name, RecordType::DS, &unproven, deadline)
            .await;
        assert!(cache.state.lock().await.entries.is_empty());
        let mut bogus = signed_ds(&name);
        bogus.answers[0].proof = Proof::Bogus;
        cache
            .insert_verified(namespace(1), &name, RecordType::DS, &bogus, deadline)
            .await;
        assert!(cache.state.lock().await.entries.is_empty());
        let tiny = VerifiedDelegationCache::new(CacheLimits {
            entries: NonZeroUsize::new(1).unwrap(),
            bytes: NonZeroUsize::new(1).unwrap(),
        });
        tiny.insert_verified(
            namespace(1),
            &name,
            RecordType::DS,
            &signed_ds(&name),
            deadline,
        )
        .await;
        assert!(tiny.state.lock().await.entries.is_empty());
    }
}
