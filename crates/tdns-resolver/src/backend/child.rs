//! A single named authority, with no search list, system hosts, or redirect walk.
use super::{
    Backend, Client, Connection, Failure, Inner, Key, Limits, Provider, diagnostics, has_ecs,
    invalid, translate, usable,
};
use futures_util::{TryStreamExt, stream};
use hickory_resolver::{
    NameServerPool, PoolContext, TlsConfig,
    config::{NameServerConfig, ResolverOpts},
    net::{
        DnsHandle, NetError,
        dnssec::{DnssecDnsHandle, ValidationPolicy},
        xfer::FirstAnswer,
    },
    proto::{
        dnssec::{
            Proof, TrustAnchors,
            rdata::{DNSKEY, RRSIG},
        },
        op::{DnsRequest, DnsRequestOptions, DnsResponse, Message, Query, ResponseCode},
        rr::{LowerName, Name, Record, RecordType},
    },
};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

pub(super) struct Authority {
    server: NameServerConfig,
    context: Arc<PoolContext>,
    provider: Provider,
    anchors: Option<Arc<TrustAnchors>>,
    validation_policy: ValidationPolicy,
}

impl Backend {
    pub(crate) fn child(
        zone: &Name,
        address: SocketAddr,
        source: Option<IpAddr>,
        anchor: Option<&DNSKEY>,
        limits: Limits,
        validation_policy: ValidationPolicy,
        counters: crate::ResolverCounters,
    ) -> io::Result<Self> {
        if address.port() == 0
            || !usable(address.ip())
            || source.is_some_and(|s| !usable(s) || s.is_ipv4() != address.is_ipv4())
        {
            return Err(invalid("invalid child address or source"));
        }
        let budget = limits.peer_budget();
        let mut server = NameServerConfig::udp_and_tcp(address.ip());
        for conn in &mut server.connections {
            conn.port = address.port();
        }
        let mut opts = ResolverOpts::default();
        opts.recursion_desired = false;
        opts.attempts = 0;
        opts.timeout = budget;
        let context = Arc::new(PoolContext::new(
            opts,
            TlsConfig::new().map_err(io::Error::other)?,
        ));
        let client = |checked: Option<&DNSKEY>| {
            let anchors = checked.map(|key| {
                let mut anchors = TrustAnchors::empty();
                anchors.insert_with_name(key.public_key(), LowerName::from(zone));
                Arc::new(anchors)
            });
            Client::Child(Box::new(Authority {
                server: server.clone(),
                context: context.clone(),
                provider: Provider {
                    counters: counters.clone(),
                    child: Some(Arc::new(zone.clone())),
                    owned_udp: false,
                    #[cfg(feature = "dnscrypt")]
                    crypt: None,
                    runtime: crate::native_sockets::Runtime::new(counters.native_sockets()),
                    encrypted: None,
                    source,
                    budget,
                    cd: false,
                    request_signatures: anchor.is_some(),
                    ecs: None,
                },
                anchors,
                validation_policy,
            }))
        };
        Ok(Self {
            counters: counters.clone(),
            normal: client(anchor),
            unchecked: anchor.map(|_| client(None)),
            plain_fallback: None,
            refused_fallback: None,
            refused_fallback_unchecked: None,
            validate: anchor.is_some(),
            validation_reuse: None,
            peer: None,
            persistent_identity: None,
            ecs: false,
            ecs_target: None,
            ecs_variants: std::sync::Mutex::new(Default::default()),
        })
    }
}

impl Authority {
    pub(super) async fn query(&self, key: &Key) -> Result<Message, Failure> {
        // Only the outer, generation-aware pool may share child work. Keep
        // Hickory's question coalescing and validation cache within one flight.
        let pool = NameServerPool::from_config(
            [self.server.clone()],
            self.context.clone(),
            self.provider.clone(),
        );
        let mut options = DnsRequestOptions::default();
        options.recursion_desired = false;
        options.edns_set_dnssec_ok = self.provider.request_signatures;
        let query = key.query.clone();
        let reply = match &self.anchors {
            None => pool.lookup(query, options).first_answer().await,
            Some(anchors) => {
                DnssecDnsHandle::with_trust_anchor(pool, anchors.clone())
                    .validation_policy(self.validation_policy)
                    .validation_cache_size(64)
                    .lookup(query, options)
                    .first_answer()
                    .await
            }
        };
        let mut msg = match reply {
            Ok(reply) => reply.into_message(),
            Err(err) => translate(key, err, None, self.provider.request_signatures)?,
        };
        let opt_out_conclusion = !msg.metadata.authentic_data
            && msg.authorities.iter().any(|rr| {
                rr.proof == Proof::Secure && matches!(&rr.data,
                    hickory_resolver::proto::rr::RData::DNSSEC(hickory_resolver::proto::dnssec::rdata::DNSSECRData::NSEC3(proof)) if proof.opt_out())
            })
            && msg.answers.iter().chain(&msg.authorities).any(|rr| {
                rr.record_type() != RecordType::RRSIG && rr.proof == Proof::Insecure
            });
        // Positive answers have no use for a fresh delegation or additional data.
        if !msg.answers.is_empty() {
            msg.authorities.clear();
        }
        if self.anchors.is_some() {
            if msg.answers.is_empty() && msg.authorities.is_empty() {
                return Err(Failure::Bogus);
            }
            keep_verified_conclusion(&mut msg.answers, opt_out_conclusion)?;
            keep_verified_conclusion(&mut msg.authorities, opt_out_conclusion)?;
        }
        Ok(msg)
    }
}

// Hickory marks the signature it used to authenticate an RRset. During a
// rollover the other signatures on that RRset can remain unverified.
#[cfg(test)]
fn keep_verified(records: &mut Vec<Record>) -> Result<(), Failure> {
    keep_verified_conclusion(records, false)
}

fn keep_verified_conclusion(
    records: &mut Vec<Record>,
    opt_out_conclusion: bool,
) -> Result<(), Failure> {
    if records.iter().all(|rr| rr.proof == Proof::Secure) {
        return Ok(());
    }

    let rrset = |rr: &Record| {
        rr.try_borrow::<RRSIG>()
            .map(|sig| sig.data().input().type_covered)
    };
    let proven: std::collections::HashSet<_> = records
        .iter()
        .filter(|rr| rr.proof == Proof::Secure)
        .filter_map(|rr| Some((&rr.name, rr.dns_class, rrset(rr)?)))
        .collect();
    for rr in records.iter().filter(|rr| rr.proof != Proof::Secure) {
        if opt_out_conclusion
            && rr.proof == Proof::Insecure
            && rr.record_type() != RecordType::RRSIG
            && proven.contains(&(&rr.name, rr.dns_class, rr.record_type()))
        {
            continue;
        }
        let covered = rrset(rr).ok_or(Failure::Bogus)?;
        if !proven.contains(&(&rr.name, rr.dns_class, covered)) {
            return Err(Failure::Bogus);
        }
    }
    records.retain(|rr| {
        rr.proof == Proof::Secure
            || opt_out_conclusion
                && rr.proof == Proof::Insecure
                && rr.record_type() != RecordType::RRSIG
    });
    Ok(())
}

/// Apply the same cut to the client's question and validator-generated work.
/// The parent, never this peer, is responsible for DS at the cut.
pub(super) fn send(
    inner: &Inner,
    zone: &Arc<Name>,
    mut request: DnsRequest,
) -> <Connection as DnsHandle>::Response {
    let fail = || NetError::from("invalid child query or response");
    let [query] = request.queries.as_slice() else {
        return Box::pin(stream::once(std::future::ready(Err(fail()))));
    };
    if !zone.zone_of(query.name())
        || (query.name() == zone.as_ref() && query.query_type() == RecordType::DS)
    {
        return Box::pin(stream::once(std::future::ready(Err(fail()))));
    }
    let query = query.clone();
    let zone = zone.clone();
    request.metadata.recursion_desired = false;
    request.metadata.authentic_data = false;
    request.metadata.checking_disabled = false;
    let trace = diagnostics::current();
    Box::pin(inner.send(request).and_then(move |reply| {
        let accepted = !has_ecs(&reply)
            && reply.queries.as_slice() == std::slice::from_ref(&query)
            && (reply.metadata.truncation || terminal(&zone, &query, &reply));
        if accepted
            && let Some(trace) = &trace
            && let Ok(mut trace) = trace.lock()
        {
            trace.observe(&reply);
        }
        std::future::ready(if accepted { Ok(reply) } else { Err(fail()) })
    }))
}

fn terminal(zone: &Name, query: &Query, reply: &DnsResponse) -> bool {
    if !reply.metadata.authoritative {
        return false;
    }
    if reply.answers.is_empty() {
        return reply
            .authorities
            .iter()
            .any(|rr| rr.name == *zone && rr.record_type() == RecordType::SOA)
            && reply.authorities.iter().all(|rr| zone.zone_of(&rr.name));
    }
    // A one-hop lookup cannot finish an alias chain or a deeper delegation.
    // Require the requested RRset here, not a pointer to a new destination.
    let requested = |kind| kind == query.query_type() || query.query_type() == RecordType::ANY;
    reply.metadata.response_code == ResponseCode::NoError
        && reply.answers.iter().any(|rr| requested(rr.record_type()))
        && reply.answers.iter().all(|rr| {
            &rr.name == query.name()
                && rr.dns_class == query.query_class()
                && match rr.try_borrow::<RRSIG>() {
                    Some(sig) => {
                        sig.data().input().signer_name == *zone
                            && requested(sig.data().input().type_covered)
                    }
                    None => requested(rr.record_type()),
                }
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_resolver::proto::rr::DNSClass;

    #[test]
    fn s05_pq_dnssec_002_child_keeps_only_proven_rollover_signatures() {
        let wire =
            include_bytes!("../../../../vendor/hickory-proto/src/dnssec/testdata/mtl_full.wire");
        let mut records = Message::from_vec(wire).unwrap().answers;
        for rr in &mut records {
            rr.proof = Proof::Secure;
        }
        let mut alternate = records
            .iter()
            .find(|rr| {
                rr.try_borrow::<RRSIG>()
                    .is_some_and(|sig| sig.data().input().type_covered == RecordType::A)
            })
            .unwrap()
            .clone();
        alternate.proof = Proof::Indeterminate;
        let mut overlap = records.clone();
        overlap.push(alternate.clone());
        keep_verified(&mut overlap).unwrap();
        assert_eq!(overlap.len(), records.len());
        assert!(overlap.iter().all(|rr| rr.proof == Proof::Secure));

        let mut different_owner = alternate.clone();
        different_owner.name = Name::root();
        let mut different_class = alternate.clone();
        different_class.dns_class = DNSClass::CH;
        let mut bad_data = records
            .iter()
            .find(|rr| rr.record_type() == RecordType::A)
            .unwrap()
            .clone();
        bad_data.proof = Proof::Bogus;
        for rr in [different_owner, different_class, bad_data] {
            let mut section = records.clone();
            section.push(rr);
            assert!(matches!(keep_verified(&mut section), Err(Failure::Bogus)));
        }

        // A secure AAAA signature cannot vouch for an unproven A signature.
        records.retain(|rr| {
            !rr.try_borrow::<RRSIG>()
                .is_some_and(|sig| sig.data().input().type_covered == RecordType::A)
        });
        records.push(alternate);
        assert!(matches!(keep_verified(&mut records), Err(Failure::Bogus)));
    }
}
