//! S05-DNSKEY-REUSE: real signatures, independent expectations and counted work.
#[path = "validation_reuse/clock.rs"]
mod clock;
use futures_util::{Stream, stream};
use hickory_net::{
    DnsHandle, NetError,
    dnssec::{AuthenticatedCache, DnssecDnsHandle, ValidationPolicy},
    xfer::FirstAnswer,
};
use hickory_proto::{
    dnssec::{
        DigestType, DnssecSigner, Proof, SigningKey, TrustAnchors,
        crypto::Ed25519SigningKey,
        rdata::{DNSKEY, DNSSECRData, DS, RRSIG},
    },
    op::{DnsRequest, DnsRequestOptions, DnsResponse, Message, OpCode, Query},
    rr::{DNSClass, Name, RData, Record, RecordSet, RecordType, rdata::A},
};
use std::{
    collections::HashMap,
    pin::Pin,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

#[derive(Clone, Default)]
struct Peer {
    replies: Arc<HashMap<(Name, RecordType), Vec<Record>>>,
    requests: Arc<Mutex<Vec<Query>>>,
    ttl_override: Option<(Arc<std::sync::atomic::AtomicU32>, RecordType)>,
}
impl DnsHandle for Peer {
    type Runtime = clock::Runtime;
    type Response = Pin<Box<dyn Stream<Item = Result<DnsResponse, NetError>> + Send>>;
    fn send(&self, request: DnsRequest) -> Self::Response {
        let q = request.queries[0].clone();
        self.requests.lock().unwrap().push(q.clone());
        let result = if let Some(records) = self.replies.get(&(q.name().clone(), q.query_type())) {
            let mut msg = Message::response(request.metadata.id, OpCode::Query);
            msg.add_query(q.clone());
            msg.add_answers(records.clone());
            if q.query_type() == RecordType::DS
                && let Some((ttl, selected)) = &self.ttl_override
            {
                for record in &mut msg.answers {
                    if record.record_type() == *selected {
                        record.ttl = record
                            .ttl
                            .min(ttl.load(std::sync::atomic::Ordering::Relaxed));
                    }
                }
            }
            DnsResponse::from_message(msg).map_err(NetError::from)
        } else {
            Err(NetError::from("unexpected synthetic validation query"))
        };
        Box::pin(stream::once(std::future::ready(result)))
    }
}
impl Peer {
    fn count(&self, name: &Name, kind: RecordType) -> usize {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|q| q.name() == name && q.query_type() == kind)
            .count()
    }
}
fn signer_with_duration(name: Name, lifetime: Duration) -> DnssecSigner {
    let key = Ed25519SigningKey::from_pkcs8(&Ed25519SigningKey::generate_pkcs8().unwrap()).unwrap();
    let public = key.to_public_key().unwrap();
    DnssecSigner::new(DNSKEY::from_key(&public), Box::new(key), name, lifetime)
}
fn signed(records: Vec<Record>, signer: &DnssecSigner, ttl: u32) -> Vec<Record> {
    let first = &records[0];
    let mut set = RecordSet::with_ttl(first.name.clone(), first.record_type(), 60);
    for record in &records {
        set.insert(record.clone(), 0);
    }
    let signature = RRSIG::from_rrset(
        &set,
        DNSClass::IN,
        (SystemTime::now() - Duration::from_secs(60)).into(),
        signer,
    )
    .unwrap();
    let mut out = records.clone();
    out.push(Record::from_rdata(
        first.name.clone(),
        60,
        RData::DNSSEC(DNSSECRData::RRSIG(signature)),
    ));
    for record in &mut out {
        record.ttl = ttl;
    }
    out
}
fn fixture(ttl: u32) -> (Peer, Arc<TrustAnchors>, Name) {
    fixture_with_duration(ttl, Duration::from_secs(3600))
}

fn fixture_with_duration(ttl: u32, lifetime: Duration) -> (Peer, Arc<TrustAnchors>, Name) {
    let root = signer_with_duration(Name::root(), lifetime);
    let child = signer_with_duration(Name::from_ascii("child.").unwrap(), lifetime);
    let zone = child.signer_name().clone();
    let mut replies = HashMap::new();
    for key in [&root, &child] {
        replies.insert(
            (key.signer_name().clone(), RecordType::DNSKEY),
            signed(
                vec![Record::from_rdata(
                    key.signer_name().clone(),
                    60,
                    RData::DNSSEC(DNSSECRData::DNSKEY(key.to_dnskey())),
                )],
                key,
                ttl,
            ),
        );
    }
    let ds = DS::from_key(
        &child.key().to_public_key().unwrap(),
        &zone,
        DigestType::SHA256,
    )
    .unwrap();
    replies.insert(
        (zone.clone(), RecordType::DS),
        signed(
            vec![Record::from_rdata(
                zone.clone(),
                60,
                RData::DNSSEC(DNSSECRData::DS(ds)),
            )],
            &root,
            ttl,
        ),
    );
    for name in ["one.child.", "two.child.", "three.child."] {
        let name = Name::from_ascii(name).unwrap();
        replies.insert(
            (name.clone(), RecordType::A),
            signed(
                vec![Record::from_rdata(
                    name,
                    60,
                    RData::A(A([192, 0, 2, 1].into())),
                )],
                &child,
                60,
            ),
        );
    }
    let mut anchors = TrustAnchors::empty();
    anchors.insert(&root.key().to_public_key().unwrap());
    (
        Peer {
            replies: Arc::new(replies),
            ..Peer::default()
        },
        Arc::new(anchors),
        zone,
    )
}
async fn ask(handle: &DnssecDnsHandle<Peer>, name: &str) -> DnsResponse {
    handle
        .lookup(
            Query::query(Name::from_ascii(name).unwrap(), RecordType::A),
            DnsRequestOptions::default(),
        )
        .first_answer()
        .await
        .unwrap()
}
fn handle(
    peer: &Peer,
    anchors: &Arc<TrustAnchors>,
    cache: &AuthenticatedCache,
) -> DnssecDnsHandle<Peer> {
    DnssecDnsHandle::with_trust_anchor(peer.clone(), anchors.clone())
        .validation_cache_size(0)
        .authenticated_cache(cache.clone())
}
#[tokio::test]
async fn s05_dnskey_reuse_eligible_queries_share_authenticated_delegation_and_keys() {
    let (peer, anchors, zone) = fixture(60);
    let cache = AuthenticatedCache::new(anchors.clone(), ValidationPolicy::AnyValid, 8, 65536);
    let monitor = cache.monitor();
    assert_eq!(monitor.limits(), (8, 65536));
    assert_eq!(monitor.try_usage(), Some((0, 0)));
    let first = handle(&peer, &anchors, &cache);
    let second = handle(&peer, &anchors, &cache); // same route's second ECS resolver
    for (h, name) in [
        (&first, "one.child."),
        (&second, "two.child."),
        (&first, "three.child."),
    ] {
        let response = ask(h, name).await;
        assert!(response.answers.iter().all(|rr| rr.proof == Proof::Secure));
        assert_eq!(response.answers[0].name, Name::from_ascii(name).unwrap());
    }
    assert_eq!(peer.count(&zone, RecordType::DNSKEY), 1);
    assert_eq!(peer.count(&zone, RecordType::DS), 1);
    assert_eq!(peer.count(&Name::root(), RecordType::DNSKEY), 1);
    assert_eq!(peer.requests.lock().unwrap().len(), 6); // three leaves + three validation queries
    assert!(
        monitor
            .try_usage()
            .is_some_and(|(entries, bytes)| entries > 0 && bytes > 0)
    );
    drop((first, second, cache));
    assert_eq!(monitor.try_usage(), None);
}
#[tokio::test]
async fn s05_dnskey_reuse_zero_lifetime_and_budgets_fall_back_to_validation() {
    for (ttl, entries, bytes) in [(0, 8, 65536), (60, 0, 65536), (60, 8, 1)] {
        let (peer, anchors, zone) = fixture(ttl);
        let cache =
            AuthenticatedCache::new(anchors.clone(), ValidationPolicy::AnyValid, entries, bytes);
        let h = handle(&peer, &anchors, &cache);
        for name in ["one.child.", "two.child."] {
            assert!(
                ask(&h, name)
                    .await
                    .answers
                    .iter()
                    .all(|rr| rr.proof == Proof::Secure)
            );
        }
        assert_eq!(peer.count(&zone, RecordType::DNSKEY), 2);
    }
}
#[tokio::test]
async fn s05_dnskey_reuse_view_policy_and_trust_generation_are_isolated() {
    let (peer, anchors, zone) = fixture(60);
    let cache = AuthenticatedCache::new(anchors.clone(), ValidationPolicy::AnyValid, 8, 65536);
    assert!(
        ask(&handle(&peer, &anchors, &cache), "one.child.")
            .await
            .answers[0]
            .proof
            .is_secure()
    );
    let other_view = AuthenticatedCache::new(anchors.clone(), ValidationPolicy::AnyValid, 8, 65536);
    ask(&handle(&peer, &anchors, &other_view), "two.child.").await;
    assert_eq!(peer.count(&zone, RecordType::DNSKEY), 2);
    let strict = handle(&peer, &anchors, &cache)
        .validation_policy(ValidationPolicy::RequireAdvertisedPostQuantum);
    ask(&strict, "three.child.").await;
    assert_eq!(peer.count(&zone, RecordType::DNSKEY), 3);
    let changed_anchors = Arc::new(TrustAnchors::empty());
    let changed = handle(&peer, &changed_anchors, &cache);
    let response = ask(&changed, "one.child.").await;
    assert!(response.answers.iter().any(|rr| rr.proof != Proof::Secure));
    assert!(peer.count(&zone, RecordType::DNSKEY) >= 4);
}

#[tokio::test]
async fn s05_dnskey_reuse_expiry_and_eviction_cannot_extend_trust_data() {
    let (peer, anchors, zone) = fixture(1);
    let cache = AuthenticatedCache::new(anchors.clone(), ValidationPolicy::AnyValid, 1, 65536);
    let h = handle(&peer, &anchors, &cache);
    ask(&h, "one.child.").await;
    assert!(cache.usage().0 <= 1 && cache.usage().1 <= 65536);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    ask(&h, "two.child.").await;
    assert_eq!(peer.count(&zone, RecordType::DNSKEY), 2);
    assert!(cache.usage().0 <= 1 && cache.usage().1 <= 65536);
    h.lookup(
        Query::query(Name::root(), RecordType::DNSKEY),
        DnsRequestOptions::default(),
    )
    .first_answer()
    .await
    .unwrap();
    ask(&h, "three.child.").await;
    assert_eq!(peer.count(&zone, RecordType::DNSKEY), 3);
}

#[cfg(feature = "fixture-roots")]
#[tokio::test]
async fn s05_ecs_validation_work_native_reuse_keeps_route_views_and_cd_isolated() {
    use hickory_proto::{
        dnssec::PublicKey,
        op::Edns,
        rr::rdata::opt::{ClientSubnet, EdnsOption},
    };
    use tdns_engine::Resolve;
    use tdns_transport::{Ingress, Transport};
    use tdns_wire::datagram::Datagram;
    use tokio::{net::UdpSocket, time::Instant};
    let (peer, _, zone) = fixture(60);
    let root_key = peer.replies[&(Name::root(), RecordType::DNSKEY)][0]
        .try_borrow::<DNSKEY>()
        .unwrap()
        .data()
        .public_key()
        .public_bytes()
        .to_vec();
    for enabled in [false, true] {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let responses = peer.replies.clone();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let events = seen.clone();
        let worker = tokio::spawn(async move {
            let mut buffer = [0; 4096];
            loop {
                let (n, source) = socket.recv_from(&mut buffer).await.unwrap();
                let query = Message::from_vec(&buffer[..n]).unwrap();
                let q = query.queries[0].clone();
                if matches!(q.query_type(), RecordType::DS | RecordType::DNSKEY) {
                    assert!(query.edns.as_ref().is_none_or(|edns| {
                        edns.options()
                            .get(hickory_proto::rr::rdata::opt::EdnsCode::Subnet)
                            .is_none()
                    }));
                }
                events.lock().unwrap().push(q.clone());
                let mut reply = Message::response(query.metadata.id, OpCode::Query);
                reply.metadata.recursion_available = true;
                reply.add_query(q.clone());
                reply.add_answers(responses[&(q.name().clone(), q.query_type())].clone());
                socket
                    .send_to(&reply.to_vec().unwrap(), source)
                    .await
                    .unwrap();
            }
        });
        let target = serde_json::json!({"mode":"udp","address":address,"validate":true,"ecs":true,"fixture_key":root_key});
        let config = serde_json::json!({"views":[{"clients":"127.0.0.0/8","default":target},{"clients":"127.0.0.2/32","default":target}],
            "limits":{"validation_reuse_entries":if enabled{8}else{0},"validation_reuse_bytes":65536}});
        let service = tdns_resolver::Setup::read(config.to_string().as_bytes())
            .unwrap()
            .service;
        for (name, ecs, client, cd) in [
            ("one.child.", "198.51.100.1", "127.0.0.1", false),
            ("two.child.", "198.51.101.1", "127.0.0.1", false),
            ("one.child.", "198.51.100.1", "127.0.0.2", false),
            ("three.child.", "198.51.102.1", "127.0.0.1", true),
            ("three.child.", "198.51.102.1", "127.0.0.1", false),
        ] {
            let mut message = Message::query();
            message.metadata.recursion_desired = true;
            message.metadata.checking_disabled = cd;
            message.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
            let mut edns = Edns::new();
            edns.set_dnssec_ok(true);
            edns.options_mut()
                .insert(EdnsOption::Subnet(ClientSubnet::new(
                    ecs.parse().unwrap(),
                    24,
                    0,
                )));
            message.set_edns(edns);
            let packet = Datagram::decode(&message.to_vec().unwrap()).unwrap();
            let ingress = Ingress {
                peer: format!("{client}:53000").parse().unwrap(),
                proxy_peer: None,
                listener: "127.0.0.1:53001".parse().unwrap(),
                transport: Transport::Udp,
                deadline: Instant::now() + Duration::from_secs(2),
            };
            let answer = service.resolve(&packet, ingress, None).await.unwrap();
            let answer = Message::from_vec(&answer.encode_public().unwrap()).unwrap();
            assert_eq!(answer.metadata.authentic_data, !cd);
            assert_eq!(answer.answers[0].name, Name::from_ascii(name).unwrap());
        }
        worker.abort();
        let _ = worker.await;
        let events = seen.lock().unwrap();
        let count = events
            .iter()
            .filter(|q| q.name() == &zone && q.query_type() == RecordType::DNSKEY)
            .count();
        assert_eq!(count, if enabled { 2 } else { 4 });
        assert_eq!(
            service
                .counters()
                .snapshot()
                .get(tdns_resolver::ResolverEvent::UpstreamExchangeAttempts),
            events.len() as u64
        );
    }
}

#[tokio::test]
async fn s05_dnskey_reuse_signature_expiry_invalidates_still_ttl_live_keys() {
    let (peer, anchors, zone) = fixture_with_duration(60, Duration::from_secs(63));
    let cache = AuthenticatedCache::new(anchors.clone(), ValidationPolicy::AnyValid, 8, 65536);
    let h = handle(&peer, &anchors, &cache);
    let query = Query::query(zone.clone(), RecordType::DNSKEY);
    let first = h
        .lookup(query.clone(), DnsRequestOptions::default())
        .first_answer()
        .await
        .unwrap();
    assert!(first.answers.iter().all(|r| r.proof.is_secure()));
    tokio::time::sleep(Duration::from_millis(3200)).await;
    let second = h
        .lookup(query, DnsRequestOptions::default())
        .first_answer()
        .await
        .unwrap();
    // The existing validator accepts the exact expiration second with TTL 0.
    // Reuse is stricter: it must fetch again and retain no expired key material.
    assert_eq!(second.answers.len(), 2);
    assert!(
        second
            .answers
            .iter()
            .all(|r| !r.proof.is_secure() || r.ttl == 0)
    );
    assert_eq!(peer.count(&zone, RecordType::DNSKEY), 2);
    assert_eq!(cache.usage(), (0, 0));
}

#[tokio::test]
async fn s05_dnskey_reuse_cached_proof_never_enlarges_fresh_ds_or_signature_ttl() {
    use std::sync::atomic::{AtomicU32, Ordering};
    for selected in [RecordType::DS, RecordType::RRSIG] {
        let (mut peer, anchors, zone) = fixture(60);
        let ttl = Arc::new(AtomicU32::new(u32::MAX));
        peer.ttl_override = Some((ttl.clone(), selected));
        let h = DnssecDnsHandle::with_trust_anchor(peer.clone(), anchors.clone())
            .validation_cache_size(64);
        let query = Query::query(zone.clone(), RecordType::DS);
        let prime = h
            .lookup(query.clone(), DnsRequestOptions::default())
            .first_answer()
            .await
            .unwrap();
        assert!(
            prime
                .answers
                .iter()
                .all(|r| r.proof.is_secure() && r.ttl > 0)
        );
        let cache = AuthenticatedCache::new(anchors, ValidationPolicy::AnyValid, 8, 65536);
        let h = h.authenticated_cache(cache.clone());
        ttl.store(0, Ordering::Relaxed);
        for _ in 0..2 {
            let response = h
                .lookup(query.clone(), DnsRequestOptions::default())
                .first_answer()
                .await
                .unwrap();
            assert_eq!(response.answers.len(), 2);
            assert!(
                response.answers.iter().all(|r| r.ttl == 0),
                "fresh TTL enlarged; selected={selected:?}"
            );
            assert_eq!(cache.usage(), (0, 0));
        }
        assert_eq!(peer.count(&zone, RecordType::DS), 3);
    }
}

#[tokio::test]
async fn s05_dnskey_reuse_cached_proof_does_not_restart_its_lifetime() {
    let (peer, anchors, zone) = fixture(60);
    let h = DnssecDnsHandle::with_trust_anchor(peer.clone(), anchors).validation_cache_size(64);
    let query = Query::query(zone.clone(), RecordType::DS);
    let first = h
        .lookup(query.clone(), DnsRequestOptions::default())
        .first_answer()
        .await
        .unwrap();
    let initial = first.answers.iter().map(|r| r.ttl).min().unwrap();
    assert!(initial > 1);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let second = h
        .lookup(query, DnsRequestOptions::default())
        .first_answer()
        .await
        .unwrap();
    assert!(
        second
            .answers
            .iter()
            .all(|r| r.proof.is_secure() && r.ttl < initial)
    );
    assert_eq!(peer.count(&zone, RecordType::DS), 2);
}

#[tokio::test]
async fn s05_dnskey_reuse_first_signature_ttl_bounds_later_ds_verdicts() {
    use std::sync::atomic::{AtomicU32, Ordering};
    let (mut peer, anchors, zone) = fixture(60);
    let signature_ttl = Arc::new(AtomicU32::new(15));
    peer.ttl_override = Some((signature_ttl.clone(), RecordType::RRSIG));
    let handle =
        DnssecDnsHandle::with_trust_anchor(peer.clone(), anchors).validation_cache_size(64);
    let query = Query::query(zone.clone(), RecordType::DS);
    for (received, expected) in [(15, 15), (60, 14)] {
        if received == 60 {
            tokio::time::sleep(Duration::from_millis(1100)).await;
        }
        signature_ttl.store(received, Ordering::Relaxed);
        let reply = handle
            .lookup(query.clone(), DnsRequestOptions::default())
            .first_answer()
            .await
            .unwrap();
        assert_eq!(reply.answers.len(), 2);
        for record in &reply.answers {
            assert!(record.proof.is_secure());
            assert!(
                record.ttl > 0 && record.ttl <= expected,
                "TTL {}",
                record.ttl
            );
        }
    }
    assert_eq!(peer.count(&zone, RecordType::DS), 2);
    assert_eq!(peer.count(&Name::root(), RecordType::DNSKEY), 1);
}

#[tokio::test]
async fn s05_dnskey_reuse_zero_signature_ttl_cannot_be_raised_by_a_cache_floor() {
    use std::sync::atomic::{AtomicU32, Ordering};
    let (mut peer, anchors, zone) = fixture(60);
    let signature_ttl = Arc::new(AtomicU32::new(0));
    peer.ttl_override = Some((signature_ttl.clone(), RecordType::RRSIG));
    let handle = DnssecDnsHandle::with_trust_anchor(peer.clone(), anchors)
        .validation_cache_size(64)
        .positive_validation_ttl(Duration::from_secs(30)..=Duration::from_secs(60));
    let query = Query::query(zone.clone(), RecordType::DS);
    for ttl in [0, 60] {
        signature_ttl.store(ttl, Ordering::Relaxed);
        let reply = handle
            .lookup(query.clone(), DnsRequestOptions::default())
            .first_answer()
            .await
            .unwrap();
        assert_eq!(reply.answers.len(), 2);
        assert!(
            reply
                .answers
                .iter()
                .all(|r| r.proof.is_secure() && r.ttl == ttl)
        );
    }
    assert_eq!(peer.count(&zone, RecordType::DS), 2);
    assert_eq!(peer.count(&Name::root(), RecordType::DNSKEY), 2);
}

#[tokio::test]
async fn s05_dnskey_reuse_wall_clock_jump_invalidates_the_same_signed_ds() {
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    for outside in [now - 3600, now + 7200] {
        let (peer, anchors, zone) = fixture(60);
        let handle =
            DnssecDnsHandle::with_trust_anchor(peer.clone(), anchors).validation_cache_size(64);
        let query = Query::query(zone.clone(), RecordType::DS);
        for wall in [now, outside] {
            let reply = clock::WALL_SECONDS
                .scope(wall, async {
                    handle
                        .lookup(query.clone(), DnsRequestOptions::default())
                        .first_answer()
                        .await
                        .unwrap()
                })
                .await;
            assert_eq!(reply.answers.len(), 2);
            let ds = reply
                .answers
                .iter()
                .find(|r| r.record_type() == RecordType::DS)
                .unwrap();
            assert_eq!(
                ds.proof,
                if wall == now {
                    Proof::Secure
                } else {
                    Proof::Bogus
                }
            );
        }
        assert_eq!(peer.count(&zone, RecordType::DS), 2);
        assert_eq!(peer.count(&Name::root(), RecordType::DNSKEY), 2);
    }
}
