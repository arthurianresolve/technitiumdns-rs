// Copyright 2015-2023 Benjamin Fry <benjaminfry@me.com>
//
// Licensed under the Apache License, Version 2.0, <LICENSE-APACHE or
// https://apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// https://opensource.org/licenses/MIT>, at your option. This file may not be
// copied, modified, or distributed except according to those terms.

//! The `DnssecDnsHandle` is used to validate all DNS responses for correct DNSSEC signatures.

use core::{
    clone::Clone,
    fmt::Display,
    hash::{Hash, Hasher},
    mem,
    ops::RangeInclusive,
    pin::Pin,
    time::Duration,
};
use std::{
    collections::{hash_map::DefaultHasher, HashMap},
    sync::Arc,
    time::Instant,
};

use futures_util::{
    future::{self, FutureExt},
    stream::{self, Stream, StreamExt},
};
use lru_cache::LruCache;
use parking_lot::Mutex;
use tracing::{debug, error, trace, warn};

use crate::{
    error::{DnsError, NetError, NoRecords},
    proto::{
        dnssec::{
            mtl_has_signed_ladder,
            rdata::{DNSSECRData, DNSKEY, DS, NSEC, RRSIG},
            Algorithm, MtlLadderCache, MtlLadderCacheSnapshot, Proof, PublicKey, TrustAnchors,
            Verifier, TBS,
        },
        op::{
            DnsRequest, DnsRequestOptions, DnsResponse, Edns, Message, OpCode, Query, ResponseCode,
        },
        rr::{
            LowerName, Name, RData, Record, RecordRef, RecordSet, RecordSetParts, RecordType,
            SerialNumber,
        },
    },
    runtime::{RuntimeProvider, Time},
    xfer::{dns_handle::DnsHandle, FirstAnswer},
};

mod error;
pub use error::{ProofError, ProofErrorKind};

mod nsec3;
use nsec3::{verify_nsec3_conclusion, verify_nsec3_insecure_delegation};

#[cfg(all(test, feature = "tokio"))]
mod handle_tests;

/// Local validation requirements, separate from configured trust anchors.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub enum ValidationPolicy {
    /// Accept any valid DNSSEC path, as required by ordinary DNSSEC validation.
    #[default]
    AnyValid,
    /// Require a post-quantum path when authenticated parent DS data advertises
    /// a supported post-quantum algorithm and digest, or a configured PQ trust
    /// anchor starts the chain. This does not require the chain above that
    /// delegation to be post-quantum.
    RequireAdvertisedPostQuantum,
}

fn post_quantum_algorithm(algorithm: Algorithm) -> bool {
    matches!(algorithm, Algorithm::MLDSA44 | Algorithm::MTLMLDSA44)
}

fn supported_pq_ds(ds: &DS) -> bool {
    ds.algorithm().is_supported()
        && post_quantum_algorithm(ds.algorithm())
        && ds.digest_type().is_supported()
}

fn pq_path_required(rrset: &RecordSet) -> ProofError {
    ProofError::new(
        Proof::Bogus,
        ProofErrorKind::PostQuantumPathRequired {
            name: rrset.name().clone(),
            record_type: rrset.record_type(),
        },
    )
}

mod authenticated_cache;
mod dname;
pub use authenticated_cache::{AuthenticatedCache, AuthenticatedCacheMonitor};

/// Performs DNSSEC validation of all DNS responses from the wrapped DnsHandle
///
/// This wraps a DnsHandle, changing the implementation `send()` to validate all
///  message responses for Query operations. Update operation responses are not validated by
///  this process.
#[derive(Clone)]
#[must_use = "queries can only be sent through a DnsHandle"]
pub struct DnssecDnsHandle<H> {
    handle: H,
    trust_anchor: Arc<TrustAnchors>,
    request_depth: usize,
    nsec3_soft_iteration_limit: u16,
    nsec3_hard_iteration_limit: u16,
    validation_cache: ValidationCache,
    authenticated_cache: Option<AuthenticatedCache>,
    mtl_ladder_cache: Arc<MtlLadderCache>,
    validation_policy: ValidationPolicy,
    // The top-level strict request creates this table for its validation clones.
    ds_signals: Option<Arc<Mutex<LruCache<LowerName, AuthenticatedDsSignal>>>>,
}

/// Best-effort occupancy and configured limit for an RRset validation cache.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ValidationCacheSnapshot {
    /// Retained validation results, or `None` if the cache lock was busy.
    pub entries: Option<usize>,
    /// Configured maximum number of retained validation results.
    pub capacity: usize,
}

impl<H: DnsHandle> DnssecDnsHandle<H> {
    /// Create a new DnssecDnsHandle wrapping the specified handle.
    ///
    /// This uses the compiled in TrustAnchor default trusted keys.
    ///
    /// # Arguments
    /// * `handle` - handle to use for all connections to a remote server.
    pub fn new(handle: H) -> Self {
        Self::with_trust_anchor(handle, Arc::new(TrustAnchors::default()))
    }

    /// Create a new DnssecDnsHandle wrapping the specified handle.
    ///
    /// This allows a custom TrustAnchor to be define.
    ///
    /// # Arguments
    /// * `handle` - handle to use for all connections to a remote server.
    /// * `trust_anchor` - custom DNSKEYs that will be trusted, can be used to pin trusted keys.
    pub fn with_trust_anchor(handle: H, trust_anchor: Arc<TrustAnchors>) -> Self {
        Self {
            handle,
            trust_anchor,
            request_depth: 0,
            // These default values are based on
            // [RFC 9276 Appendix A](https://www.rfc-editor.org/rfc/rfc9276.html#appendix-A)
            nsec3_soft_iteration_limit: 100,
            nsec3_hard_iteration_limit: 500,
            validation_cache: ValidationCache::new(DEFAULT_VALIDATION_CACHE_SIZE),
            authenticated_cache: None,
            mtl_ladder_cache: Arc::new(MtlLadderCache::default()),
            validation_policy: ValidationPolicy::AnyValid,
            ds_signals: None,
        }
    }

    /// Set an explicit local validation policy. The default accepts any valid path.
    pub fn validation_policy(mut self, policy: ValidationPolicy) -> Self {
        self.validation_policy = policy;
        self
    }

    /// Reuse bounded, locally authenticated positive DS/DNSKEY answers.
    /// Incompatible trust or policy contexts always miss rather than bypass validation.
    pub fn authenticated_cache(mut self, cache: AuthenticatedCache) -> Self {
        self.authenticated_cache = Some(cache);
        self
    }

    /// Set custom NSEC3 iteration limits
    ///
    /// # Arguments
    /// * `soft_limit` - the soft limit for NSEC3 iterations. NSEC3 records with iteration counts
    ///   above this limit, but below the hard limit will evaluate to Proof::Insecure.
    /// * `hard_limit` - the hard limit for NSEC3 iterations. NSEC3 records with iteration counts
    ///   above this limit will evaluate to Proof::Bogus.
    pub fn nsec3_iteration_limits(
        mut self,
        soft_limit: Option<u16>,
        hard_limit: Option<u16>,
    ) -> Self {
        if let Some(soft) = soft_limit {
            self.nsec3_soft_iteration_limit = soft;
        }

        if let Some(hard) = hard_limit {
            self.nsec3_hard_iteration_limit = hard;
        }

        self
    }

    /// Set a custom validation cache size
    ///
    /// # Arguments
    /// * `capacity` - the desired capacity of the DNSSEC validation cache.
    pub fn validation_cache_size(mut self, capacity: usize) -> Self {
        self.validation_cache = ValidationCache::new(capacity);
        self
    }

    /// Sample RRset validation-cache occupancy without waiting for its lock.
    pub fn validation_cache_snapshot(&self) -> ValidationCacheSnapshot {
        self.validation_cache.snapshot()
    }

    /// Sample retained authenticated MTL ladders without waiting for the cache lock.
    pub fn mtl_ladder_cache_snapshot(&self) -> MtlLadderCacheSnapshot {
        self.mtl_ladder_cache.snapshot()
    }

    /// Set custom negative response validation cache TTL range
    ///
    /// # Arguments
    /// * `ttl` - A range of permissible TTL values for negative responses.
    ///
    /// Validation cache TTLs are based on the Rrset TTL value, but will be clamped to
    /// this value, if specified, for negative responses.
    pub fn negative_validation_ttl(mut self, ttl: RangeInclusive<Duration>) -> Self {
        self.validation_cache.negative_ttl = Some(ttl);
        self
    }

    /// Set custom positive response validation cache TTL range
    ///
    /// # Arguments
    /// * `ttl` - A range of permissible TTL values for positive responses.
    ///
    /// A configured minimum cannot extend an authenticated RRset or its selected
    /// signature beyond the received lifetime.
    pub fn positive_validation_ttl(mut self, ttl: RangeInclusive<Duration>) -> Self {
        self.validation_cache.positive_ttl = Some(ttl);
        self
    }

    async fn verify_response(
        self,
        result: Result<DnsResponse, NetError>,
        query: Query,
        options: DnsRequestOptions,
        inspect_ds_signal: bool,
    ) -> Result<DnsResponse, NetError> {
        let mut message = match result {
            Ok(response) => response,
            // Translate NoRecordsFound errors into a DnsResponse message so the rest of the
            // DNSSEC handler chain can validate negative responses.
            Err(NetError::Dns(DnsError::NoRecordsFound(NoRecords {
                query,
                soa,
                authorities,
                response_code,
                ..
            }))) => {
                debug!("translating NoRecordsFound to DnsResponse for {query}");
                let mut msg = Message::query();
                msg.add_query(*query);
                msg.metadata.response_code = response_code;

                if let Some(authorities) = authorities {
                    for record in authorities.iter() {
                        msg.add_authority(record.clone());
                    }
                }

                // Make sure we preserve the SOA record. It is not obvious whether we need this;
                // most callers should preserve it, but not every caller might.
                // TODO: be more principled about how this is handled.
                if let Some(soa) = soa {
                    let soa = soa.into_record_of_rdata();
                    if !msg.authorities.iter().any(|r| r == &soa) {
                        msg.add_authority(soa);
                    }
                }

                match DnsResponse::from_message(msg.into_response()) {
                    Ok(response) => response,
                    Err(err) => {
                        return Err(NetError::from(format!(
                            "unable to construct DnsResponse: {err:?}"
                        )));
                    }
                }
            }
            Err(err) => return Err(err),
        };

        // Reject foreign-class records in answers/authorities/additionals.
        // We only issue IN-class queries.
        for record in message
            .answers
            .iter()
            .chain(message.authorities.iter())
            .chain(message.additionals.iter())
        {
            if record.dns_class == query.query_class {
                continue;
            }
            error!(
                %query,
                record_name = %record.name,
                record_class = %record.dns_class,
                record_type = %record.record_type(),
                "rejecting response: record class does not match query class",
            );
            return Err(NetError::ForeignClassRecord {
                record_name: record.name.clone(),
                record_class: record.dns_class,
                record_type: record.record_type(),
            });
        }

        debug!(
            "validating message_response: {}, with {} trust_anchors",
            message.id,
            self.trust_anchor.len(),
        );

        // use the same current time value for all rrsig + rrset pairs.
        let current_time = <H::Runtime as RuntimeProvider>::Timer::current_time() as u32;

        // A condensed RRSIG may depend on a ladder attached to another RRset.
        // Collect before splitting sections or racing signature candidates. These
        // bytes remain untrusted until checked with an authenticated DNSKEY.
        let mtl_ladders = message
            .answers
            .iter()
            .chain(message.authorities.iter())
            .chain(message.additionals.iter())
            .filter_map(|record| record.try_borrow::<RRSIG>())
            .filter(|sig| {
                sig.data().input().algorithm == Algorithm::MTLMLDSA44
                    && mtl_has_signed_ladder(sig.data().sig())
            })
            .take(64)
            .map(|sig| sig.data().clone())
            .collect();
        let proofs = ResponseProofs {
            mtl_ladders,
            dnskeys: Mutex::default(),
        };

        // group the record sets by name and type
        //  each rrset type needs to validated independently
        let answers = mem::take(&mut message.answers);
        let authorities = mem::take(&mut message.authorities);
        let additionals = mem::take(&mut message.additionals);

        let answers = self
            .verify_rrsets(
                &query,
                answers,
                options,
                current_time,
                &proofs,
                RrsetSection::Answer { inspect_ds_signal },
            )
            .await;
        // A proven explicit CNAME cannot coexist with DS at its owner. A
        // policy probe needs no proof about the target.
        if inspect_ds_signal
            && !message.truncation
            && matches!(
                message.response_code,
                ResponseCode::NoError | ResponseCode::NXDomain
            )
            && authenticated_ds_alias(&query, &answers)
        {
            message.insert_answers(answers);
            return Ok(message);
        }
        let authorities = self
            .verify_rrsets(&query, authorities, options, current_time, &proofs, RrsetSection::Other)
            .await;
        let additionals = self
            .verify_rrsets(&query, additionals, options, current_time, &proofs, RrsetSection::Other)
            .await;

        // If we have any wildcard records, they must be validated with covering
        // NSEC/NSEC3 records.  RFC 4035 5.3.4, 5.4, and RFC 5155 7.2.6.
        let must_validate_nsec = answers.iter().any(|rr| match &rr.data {
            RData::DNSSEC(DNSSECRData::RRSIG(rrsig)) => {
                rrsig.input().num_labels < rr.name.num_labels()
            }
            _ => false,
        });

        message.insert_answers(answers);
        message.insert_authorities(authorities);
        message.insert_additionals(additionals);

        if !message.authorities.is_empty()
            && message
                .authorities
                .iter()
                .all(|x| x.proof == Proof::Insecure)
        {
            let search_start_name = match query.query_type {
                RecordType::DS => query.name.base_name(),
                _ => query.name.clone(),
            };
            if let Err(err) = self.find_ds_records(search_start_name, options).await {
                if err.proof == Proof::Insecure {
                    return Ok(message);
                }
            }
        }

        let nsec3s = message
            .authorities
            .iter()
            .filter_map(|rr| {
                if rr.proof == Proof::Secure {
                    match &rr.data {
                        RData::DNSSEC(DNSSECRData::NSEC3(nsec3)) => Some((&rr.name, nsec3)),
                        _ => None,
                    }
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();

        let nsecs = message
            .authorities
            .iter()
            .filter_map(|rr| {
                if rr.proof == Proof::Secure {
                    match &rr.data {
                        RData::DNSSEC(DNSSECRData::NSEC(nsec)) => Some((&rr.name, nsec)),
                        _ => None,
                    }
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();

        // Both NSEC and NSEC3 records cannot coexist during
        // transition periods, as per RFC 5515 10.4.3 and
        // 10.5.2
        // RFC 2308 §2.1: a CNAME owner exists even when its target does not.
        // Check the denial against the terminal name once each explicit
        // alias has a determinate security status. Wildcard aliases need
        // their own denial proofs.
        let terminal = if !must_validate_nsec && (!nsecs.is_empty() || !nsec3s.is_empty()) {
            negative_alias_target(&query, &message)
        } else {
            None
        };
        let denial_query = terminal.as_ref().unwrap_or(&query);
        let denial_answers = if terminal.is_some() {
            &[][..]
        } else {
            &message.answers
        };
        let mut opt_out_dependency = false;
        let nsec_proof = match (!nsec3s.is_empty(), !nsecs.is_empty(), must_validate_nsec) {
            (true, false, _) => {
                let conclusion = verify_nsec3_conclusion(denial_query, find_soa_name(&message),
                    message.response_code, denial_answers, &nsec3s,
                    self.nsec3_soft_iteration_limit, self.nsec3_hard_iteration_limit);
                opt_out_dependency = conclusion.opt_out_dependency;
                conclusion.proof
            },
            (false, true, _) => verify_nsec(
                denial_query,
                find_soa_name(&message),
                message.response_code,
                denial_answers,
                &nsecs,
            ),
            (true, true, _) => {
                warn!(
                    "response contains both NSEC and NSEC3 records\nQuery:\n{query:?}\nResponse:\n{message:?}"
                );
                Proof::Bogus
            }
            (false, false, true) => {
                warn!("response contains wildcard RRSIGs, but no NSEC/NSEC3s are present.");
                Proof::Bogus
            }
            (false, false, false) => {
                // Return Ok if this is a valid positive response with no NSEC/NSEC3 records and no
                // wildcard RRSIGs.
                if message.answers.iter().any(|record| {
                    record.name == query.name
                        && (record.record_type() == RecordType::CNAME
                            || record.record_type() == query.query_type)
                }) {
                    return Ok(message);
                }

                // Calling find_ds_records for a DS query will cause a validation loop if the zone being
                // queried is insecure and its parent zone is insecure (no DS records will exist and no
                // NSEC records will be available to prove that non-existence.)  Return ok/insecure:
                //
                // * If the query type is DS *and* the parent zone is Insecure
                // * For other query types, if the queried name is provably Insecure
                if let Err(err) = self
                    .find_ds_records(
                        match query.query_type() {
                            RecordType::DS => query.name().base_name(),
                            _ => query.name().clone(),
                        },
                        options,
                    )
                    .await
                {
                    if err.proof == Proof::Insecure {
                        return Ok(message);
                    }
                }

                // If neither of the two conditions above are true, the response is Bogus - we should
                // have a covering NSEC/NSEC3 record for this scenario.
                warn!(
                    "response does not contain NSEC or NSEC3 records. Query: {query:?} response: {message:?}"
                );
                Proof::Bogus
            }
        };

        if !nsec_proof.is_secure() {
            debug!("returning Nsec error for {} {nsec_proof}", query.name());
            // TODO change this to remove the NSECs, like we do for the others?
            return Err(NetError::from(DnsError::Nsec {
                query: Box::new(query.clone()),
                response: Box::new(message),
                proof: nsec_proof,
            }));
        }

        if opt_out_dependency {
            // RFC 5155 9.2: an authenticated interval with an opt-out next
            // closer does not authenticate the expanded/negative conclusion.
            // Keep the NSEC3 RRsets Secure for delegation classification.
            message.metadata.authentic_data = false;
            for record in &mut message.answers {
                if record.record_type() != RecordType::RRSIG && record.proof == Proof::Secure {
                    record.proof = Proof::Insecure;
                }
            }
            for record in &mut message.authorities {
                let conclusion_record = record.record_type() == RecordType::SOA;
                if conclusion_record && record.proof == Proof::Secure {
                    record.proof = Proof::Insecure;
                }
            }
        }
        Ok(message)
    }

    /// This pulls all answers returned in a Message response and returns a future which will
    ///  validate all of them.
    async fn verify_rrsets(
        &self,
        query: &Query,
        records: Vec<Record>,
        options: DnsRequestOptions,
        current_time: u32,
        response: &ResponseProofs,
        section: RrsetSection,
    ) -> Vec<Record> {
        let aliases = if matches!(section, RrsetSection::Answer { .. }) {
            dname::unsigned_alias_owners(&records)
        } else {
            Vec::new()
        };
        // In order of first appearance: the records are rebuilt in this order, and a
        // hash order would shuffle a CNAME chain the recursor has already ordered.
        let mut rrset_types: Vec<(Name, RecordType)> = Vec::new();

        for rrset in records
            .iter()
            .filter(|rr| {
                let kind = rr.record_type();
                // Nested lookups only need the records that establish a chain
                // of trust and the alias at the exact DS policy probe name.
                kind != RecordType::RRSIG
                    && (self.request_depth <= 1
                        || matches!(
                            kind,
                            RecordType::DNSKEY
                                | RecordType::DS
                                | RecordType::NSEC
                                | RecordType::NSEC3
                                | RecordType::SOA
                        )
                        || (matches!(section, RrsetSection::Answer { inspect_ds_signal: true })
                            && kind == RecordType::CNAME
                            && rr.name == query.name))
            })
            .map(|rr| (rr.name.clone(), rr.record_type()))
        {
            if !rrset_types.contains(&rrset) {
                rrset_types.push(rrset);
            }
        }

        // there were no records to verify
        if rrset_types.is_empty() {
            return records;
        }

        // Records for return, eventually, all records will be returned in here
        let mut return_records = Vec::with_capacity(records.len());

        // Removing the RRSIGs from the original records, the rest of the records will be mutable to remove those evaluated
        //    and the remainder after all evalutions will be returned.
        let (mut rrsigs, mut records) = records
            .into_iter()
            .partition::<Vec<_>, _>(|r| r.record_type().is_rrsig());

        for (name, record_type) in rrset_types {
            // collect all the rrsets to verify
            let current_rrset;
            (current_rrset, records) = records
                .into_iter()
                .partition::<Vec<_>, _>(|rr| rr.record_type() == record_type && rr.name == name);

            let current_rrsigs;
            (current_rrsigs, rrsigs) = rrsigs.into_iter().partition::<Vec<_>, _>(|rr| {
                rr.try_borrow::<RRSIG>()
                    .map(|rr| rr.name() == &name && rr.data().input().type_covered == record_type)
                    .unwrap_or_default()
            });

            let mut rrset = RecordSet::new(name.clone(), record_type, 0);
            rrset.set_records(current_rrset);
            rrset.set_rrsigs(current_rrsigs);

            if record_type == RecordType::CNAME && aliases.contains(&name) {
                // Synthesized CNAMEs have no RRSIG. Defer their proof until the
                // DNAME has been checked, regardless of record order. Until
                // then they must not inherit any caller-supplied proof status.
                for mut record in rrset.into_parts().records {
                    record.proof = Proof::Bogus;
                    return_records.push(record);
                }
                continue;
            }

            debug!(
                "verifying: {name} record_type: {record_type}, rrsigs: {rrsig_len}",
                rrsig_len = rrsigs.len()
            );

            // verify this rrset
            let context = RrsetVerificationContext {
                query,
                rrset: &rrset,
                options,
                current_time,
                mtl_ladders: &response.mtl_ladders,
                dnskeys: &response.dnskeys,
            };
            let key = context.key(self.validation_policy);
            let proof = match self.validation_cache.get(&key, &context) {
                Some(cached) => cached,
                None => {
                    // Generally, the RRSET will be validated by `verify_default_rrset()`. There are additional
                    //  checks that happen after the RRSET is successfully validated. In the case of DNSKEYs this
                    //  triggers `verify_dnskey_rrset()`. If it's an NSEC record, then the NSEC record will be
                    //  validated to prove it's correctness. There is a special case for DNSKEY, where if the RRSET
                    //  is unsigned, `rrsigs` is empty, then an immediate `verify_dnskey_rrset()` is triggered. In
                    //  this case, it's possible the DNSKEY is a trust_anchor and is not self-signed.
                    let proof = match context.rrset.record_type() {
                        RecordType::DNSKEY => self.verify_dnskey_rrset(&context).await,
                        _ => self.verify_default_rrset(&context).await,
                    }
                    .map(|proof| proof.limit_to_received_ttls(&context));

                    match &proof {
                        // These could be transient errors that should be retried.
                        Err(e) if matches!(e.kind(), ProofErrorKind::Net { .. }) => {
                            debug!("not caching DNSSEC validation with ProofErrorKind::Net")
                        }
                        _ => {
                            self.validation_cache.insert(proof.clone(), key, &context);
                        }
                    }

                    proof
                }
            };

            let proof = match proof {
                Ok(proof) => {
                    debug!("verified: {name} record_type: {record_type}",);
                    proof
                }
                Err(err) => {
                    match err.kind() {
                        ProofErrorKind::DsResponseInsecure { .. } => {
                            debug!("verified insecure {name}/{record_type}")
                        }
                        kind => {
                            debug!("failed to verify: {name} record_type: {record_type}: {kind}")
                        }
                    }
                    RrsetProof {
                        proof: err.proof,
                        adjusted_ttl: None,
                        rrsig_index: None,
                        mtl_signature: None,
                    }
                }
            };

            let RrsetProof {
                proof,
                adjusted_ttl,
                rrsig_index: rrsig_idx,
                mtl_signature,
            } = proof;

            let RecordSetParts {
                records: current_rrset,
                rrsigs: current_rrsigs,
                ..
            } = rrset.into_parts();

            for mut record in current_rrset {
                record.proof = proof;
                if let (Proof::Secure, Some(ttl)) = (proof, adjusted_ttl) {
                    record.ttl = ttl;
                }

                return_records.push(record);
            }

            // only mark the RRSIG used for the proof
            let mut current_rrsigs = current_rrsigs;
            if let Some(rrsig_idx) = rrsig_idx {
                if let Some(rrsig) = current_rrsigs.get_mut(rrsig_idx) {
                    // Preserve the authenticated ladder when caching or serving
                    // this RRset separately from the original response.
                    if let (Some(complete), RData::DNSSEC(DNSSECRData::RRSIG(sig))) =
                        (mtl_signature, &mut rrsig.data)
                    {
                        *sig = RRSIG::from_sig(sig.input().clone(), complete);
                    }
                    rrsig.proof = proof;
                    if let (Proof::Secure, Some(ttl)) = (proof, adjusted_ttl) {
                        rrsig.ttl = ttl;
                    }
                } else {
                    warn!(
                        "bad rrsig index {rrsig_idx} rrsigs.len = {}",
                        current_rrsigs.len()
                    );
                }
            }

            // push all the RRSIGs back to the return
            return_records.extend(current_rrsigs);
        }

        // Add back all the RRSIGs and any records that were not verified
        return_records.extend(rrsigs);
        return_records.extend(records);
        dname::authenticate_aliases(&mut return_records, &aliases);
        return_records
    }

    /// DNSKEY-specific verification
    ///
    /// A DNSKEY needs to be checked against a DS record provided by the parent zone.
    ///
    /// A DNSKEY that's part of the trust anchor does not need to have its DS record (which may
    /// not exist as it's the case of the root zone) nor its RRSIG validated. If an RRSIG is present
    /// it will be validated.
    ///
    /// # Return
    ///
    /// If Ok, returns an RrsetProof containing the proof, adjusted TTL, and an index of the RRSIG used for
    /// validation of the rrset.
    ///
    /// # Panics
    ///
    /// This method should only be called to validate DNSKEYs, see `verify_default_rrset` for other record types.
    ///  if a non-DNSKEY RRSET is passed into this method it will always panic.
    async fn verify_dnskey_rrset(
        &self,
        context: &RrsetVerificationContext<'_>,
    ) -> Result<RrsetProof, ProofError> {
        let RrsetVerificationContext {
            rrset,
            current_time,
            options,
            ..
        } = context;

        // Ensure that this method is not misused
        if RecordType::DNSKEY != rrset.record_type() {
            panic!("All other RRSETs must use verify_default_rrset");
        }

        debug!(
            rrset_name = ?rrset.name(),
            rrset_type = ?rrset.record_type(),
            "validating rrset with dnskeys",
        );

        let mut dnskey_proofs =
            Vec::<(Proof, Option<u32>, Option<usize>)>::with_capacity(rrset.records_count());
        dnskey_proofs.resize(rrset.records_count(), (Proof::Bogus, None, None));

        // Check if the DNSKEYs are in the trust anchors.
        let mut anchored_pq = false;
        for (r, proof) in rrset.records(false).zip(dnskey_proofs.iter_mut()) {
            let Some(dnskey) = r.try_borrow::<DNSKEY>() else {
                continue;
            };

            proof.0 = self.is_dnskey_in_root_store(&dnskey, &rrset.name().into());
            anchored_pq |= proof.0.is_secure()
                && post_quantum_algorithm(dnskey.data().public_key().algorithm());
        }
        // A DS match authenticates a key for checking the DNSKEY RRset's RRSIG;
        // it does not authenticate the entire RRset when that RRSIG is absent,
        // expired, or invalid. Only an explicit trust anchor can bypass it.
        let all_dnskeys_trust_anchors = dnskey_proofs.iter().all(|p| p.0.is_secure());

        // A trusted key can verify the DNSKEY RRset's RRSIG and thereby
        // authenticate its other keys. Fetch DS only when no key is anchored.
        let ds_records =
            if dnskey_proofs.iter().all(|p| !p.0.is_secure()) && !rrset.name().is_root() {
                // Need to get DS records for each DNSKEY.
                // Every DNSKEY other than the root zone's keys may have a corresponding DS record.
                self.fetch_ds_records(rrset.name().clone(), *options)
                    .await?
            } else {
                debug!("ignoring DS lookup for root zone or registered keys");
                Vec::default()
            };
        let require_pq = self.requires_pq_ds(&ds_records)
            || (self.validation_policy == ValidationPolicy::RequireAdvertisedPostQuantum
                && anchored_pq);

        // if the DS records are not empty and they also have no supported algorithms, then this is INSECURE
        // for secure DS records the BOGUS check happens after DNSKEYs are evaluated against the DS
        if ds_records
            .iter()
            .filter(|ds| ds.proof.is_secure() || ds.proof.is_insecure())
            .all(|ds| !ds.data.algorithm().is_supported() || !ds.data.digest_type().is_supported())
            && !ds_records.is_empty()
        {
            debug!(
                "all dnskeys use unsupported algorithms and there are no supported DS records in the parent zone"
            );
            // cannot validate; mark as insecure
            return Err(ProofError::new(
                Proof::Insecure,
                ProofErrorKind::UnsupportedKeyAlgorithm,
            ));
        }

        // verify all dnskeys individually against the DS records
        for (r, proof) in rrset.records(false).zip(dnskey_proofs.iter_mut()) {
            let Some(dnskey) = r.try_borrow() else {
                continue;
            };

            if proof.0.is_secure() {
                continue;
            }

            // need to track each proof on each dnskey to ensure they are all validated
            match verify_dnskey(&dnskey, &ds_records) {
                Ok(pf) => *proof = (pf, None, None),
                Err(err) => *proof = (err.proof, None, None),
            }
        }

        // There may have been a key-signing key for the zone,
        //   we need to verify all the other DNSKEYS in the zone against it (i.e. the rrset)
        for (i, rrsig) in rrset.rrsigs().iter().enumerate() {
            // These should all match, but double checking...
            let Some(rrsig) = rrsig.try_borrow::<RRSIG>() else {
                continue;
            };
            if require_pq && !post_quantum_algorithm(rrsig.data().input().algorithm) {
                continue;
            }
            let signer_name = &rrsig.data().input().signer_name;

            let rrset_proof = rrset
                .records(false)
                .zip(dnskey_proofs.iter())
                .filter(|(_, (proof, ..))| proof.is_secure())
                .filter(|(r, _)| &r.name == signer_name)
                .filter_map(|(r, (proof, ..))| {
                    RecordRef::<'_, DNSKEY>::try_from(r)
                        .ok()
                        .map(|r| (r, proof))
                })
                .find_map(|(dnskey, proof)| {
                    verify_rrset_with_dnskey(
                        dnskey,
                        *proof,
                        &rrsig,
                        rrset,
                        *current_time,
                        &self.mtl_ladder_cache,
                        context.mtl_ladders,
                    )
                    .ok()
                });

            if let Some(mut proof) = rrset_proof {
                proof.rrsig_index = Some(i);
                return Ok(proof);
            }
        }

        // if it was just the root DNSKEYS with no RRSIG, we'll accept the entire set, or none
        if all_dnskeys_trust_anchors {
            let proof = dnskey_proofs.pop().unwrap(/* This can not happen due to above test */);
            return Ok(RrsetProof {
                proof: proof.0,
                adjusted_ttl: proof.1,
                rrsig_index: proof.2,
                mtl_signature: None,
            });
        }

        if require_pq {
            return Err(pq_path_required(rrset));
        }

        if !ds_records.is_empty() {
            // there were DS records, but no DNSKEYs, we're in a bogus state
            trace!(
                rrset_name = ?rrset.name(),
                ?ds_records,
                "bogus validation: missing dnskeys, but have ds records",
            );
            return Err(ProofError::new(
                Proof::Bogus,
                ProofErrorKind::DsRecordsButNoDnskey {
                    name: rrset.name().clone(),
                },
            ));
        }

        // There were DS records or RRSIGs, but none of the signatures could be validated, so we're in a
        // bogus state. If there was no DS record, it should have gotten an NSEC upstream, and returned
        // early above.
        trace!(rrset_name = ?rrset.name(), "no dnskey found");
        Err(ProofError::new(
            Proof::Bogus,
            ProofErrorKind::DnskeyNotFound {
                name: rrset.name().clone(),
            },
        ))
    }

    /// Checks whether a DS RRset exists for the zone containing a name.
    ///
    /// Returns an error with an `Insecure` proof if the zone is proven to be insecure. Returns
    /// `Ok(())` if the zone is secure.
    ///
    /// This first finds the nearest zone cut at or above the given name, by making NS queries.
    /// Then, the DS RRset at the delegation point is requested. The DS response is validated to
    /// determine if any DS records exist or not, and thus whether the zone is secure, insecure, or
    /// bogus. See [RFC 6840 section 6.1](https://datatracker.ietf.org/doc/html/rfc6840#section-6.1)
    /// and [RFC 4035 section 4.2](https://datatracker.ietf.org/doc/html/rfc4035#section-4.2).
    async fn find_ds_records(
        &self,
        name: Name,
        options: DnsRequestOptions,
    ) -> Result<(), ProofError> {
        let mut ancestor = name.clone();
        let zone = loop {
            if ancestor.is_root() {
                return Err(ProofError::ds_should_exist(name));
            }

            // Make an un-verified request for the NS RRset at this ancestor name.
            let query = Query::query(ancestor.clone(), RecordType::NS);
            let result = self
                .handle
                .lookup(query.clone(), options)
                .first_answer()
                .await;
            match result {
                Ok(response) => {
                    if response.all_sections().any(|record| {
                        record.record_type() == RecordType::NS && record.name == ancestor
                    }) {
                        break ancestor;
                    }
                }
                Err(e) if e.is_no_records_found() || e.is_nx_domain() => {}
                Err(net) => {
                    return Err(ProofError::new(
                        Proof::Bogus,
                        ProofErrorKind::Net { query, net },
                    ));
                }
            }

            ancestor = ancestor.base_name();
        };

        self.fetch_ds_records(zone, options).await?;
        Ok(())
    }

    /// Retrieves DS records for the given zone.
    async fn fetch_ds_records(
        &self,
        zone: Name,
        options: DnsRequestOptions,
    ) -> Result<Vec<Record<DS>>, ProofError> {
        let signal_window = self
            .ds_signals
            .as_ref()
            .filter(|_| self.validation_policy == ValidationPolicy::RequireAdvertisedPostQuantum)
            .map(|signals| (signals, Instant::now()));
        let mut response = match self
            .lookup(Query::query(zone.clone(), RecordType::DS), options)
            .first_answer()
            .await
        {
            Ok(response) => response,
            Err(net) => {
                return Err(ProofError::new(
                    Proof::Bogus,
                    ProofErrorKind::Net {
                        query: Query::query(zone.clone(), RecordType::DS),
                        net,
                    },
                ));
            }
        };

        if response
            .answers
            .iter()
            .filter(|r| r.record_type() == RecordType::DS)
            .any(|r| r.proof.is_secure())
        {
            // This is a secure DS RRset.
            if let Some((signals, signal)) = signal_window.and_then(|(signals, started)| {
                AuthenticatedDsSignal::from_response(&response, &zone, started)
                    .map(|signal| (signals, signal))
            }) {
                signals.lock().insert(LowerName::from(&zone), signal);
            }
            let all_records = mem::take(&mut response.answers)
                .into_iter()
                .filter_map(|r| {
                    r.map(|data| match data {
                        RData::DNSSEC(DNSSECRData::DS(ds)) => Some(ds),
                        _ => None,
                    })
                });

            let mut supported_records = vec![];
            let mut all_unknown = None;
            for record in all_records {
                // A chain can be either SECURE or INSECURE, but we should not trust BOGUS or other
                // records.
                if (!record.data.algorithm().is_supported()
                    || !record.data.digest_type().is_supported())
                    && (record.proof.is_secure() || record.proof.is_insecure())
                {
                    all_unknown.get_or_insert(true);
                    continue;
                }
                all_unknown = Some(false);

                supported_records.push(record);
            }

            return if all_unknown.unwrap_or(false) {
                Err(ProofError::new(
                    Proof::Insecure,
                    ProofErrorKind::UnknownKeyAlgorithm,
                ))
            } else if !supported_records.is_empty() {
                Ok(supported_records)
            } else {
                Err(ProofError::ds_should_exist(zone))
            };
        }

        if response
            .answers
            .iter()
            .any(|r| r.record_type() == RecordType::DS)
        {
            return Err(ProofError::ds_should_exist(zone));
        }

        // Per RFC 6840 section 4.4, beyond checking the proof of nonexistence of a DS
        // record at this name, we also need to check for proof that there is an NS
        // record, or could be an NS record, at this name.

        // Case 1: Matching NSEC record exists that proves NS is present and DS is not
        // present. This is definitively an insecure delegation.
        if response.authorities.iter().any(|record| {
            if record.proof != Proof::Secure {
                return false;
            }
            let RData::DNSSEC(DNSSECRData::NSEC(nsec)) = &record.data else {
                return false;
            };
            record.name == zone
                && nsec.type_set().contains(RecordType::NS)
                && !nsec.type_set().contains(RecordType::DS)
                && !nsec.type_set().contains(RecordType::SOA)
        }) {
            debug!(
                %zone,
                "marking zone as insecure based on secure NSEC proof",
            );
            return Err(ProofError::new(
                Proof::Insecure,
                ProofErrorKind::DsResponseInsecure { name: zone },
            ));
        }

        // Gather NSEC3 records.
        let nsec3s = response
            .authorities
            .iter()
            .filter_map(|record| {
                if record.proof != Proof::Secure {
                    return None;
                }

                let RData::DNSSEC(DNSSECRData::NSEC3(nsec3)) = &record.data else {
                    return None;
                };

                Some((&record.name, nsec3))
            })
            .collect::<Vec<_>>();

        // Case 2: Matching NSEC3 record exists that proves NS is present and DS is not
        // present. This is definitively an insecure delegation.
        //
        // Case 3: There is an NSEC3 record that covers the name and has the opt-out bit
        // set. There could be an insecure delegation at this name, but there is no way
        // to know for certain due to the use of the opt-out flag.
        if !nsec3s.is_empty() && verify_nsec3_insecure_delegation(&zone, &nsec3s) {
            debug!(
                %zone,
                "marking zone as insecure based on secure NSEC3 proof",
            );
            return Err(ProofError::new(
                Proof::Insecure,
                ProofErrorKind::DsResponseInsecure { name: zone },
            ));
        }

        // Case 4: There is an insecure delegation further up the tree.
        //
        // We check that parent zone is insecure by looking for at least one `Proof::Insecure`
        // attached to a record with name that is at or above the child zone. Most servers
        // will include an SOA record in NODATA responses, so we should see an insecure
        // proof on at least that record.
        if response
            .all_sections()
            .any(|r| r.name.zone_of(&zone) && r.proof == Proof::Insecure)
        {
            debug!(
                %zone,
                "marking zone as insecure based on insecure parent zone",
            );
            return Err(ProofError::new(
                Proof::Insecure,
                ProofErrorKind::DsResponseInsecure { name: zone },
            ));
        }

        // Case 5: The response does not contain any records that could carry an
        // insecure proof (some servers return an empty authority section for DS
        // queries in insecure zones). Check whether the parent zone is insecure
        // directly instead.
        match Box::pin(self.find_ds_records(zone.base_name(), options)).await {
            Err(err) if err.proof == Proof::Insecure => {
                debug!(
                    %zone,
                    "marking zone as insecure based on insecure parent zone lookup",
                );
                return Err(ProofError::new(
                    Proof::Insecure,
                    ProofErrorKind::DsResponseInsecure { name: zone },
                ));
            }
            Ok(()) | Err(_) => {}
        }

        debug!(
            %zone,
            "could not prove insecure delegation",
        );
        Err(ProofError::new(
            Proof::Bogus,
            ProofErrorKind::DsRecordShouldExist { name: zone },
        ))
    }

    /// Verifies that the key is a trust anchor.
    ///
    /// # Returns
    ///
    /// Proof::Secure if registered in the root store, Proof::Bogus if not
    fn is_dnskey_in_root_store(&self, rr: &RecordRef<'_, DNSKEY>, name: &LowerName) -> Proof {
        let dns_key = rr.data();
        let pub_key = dns_key.public_key();

        // Checks to see if the key is valid against the registered root certificates
        if self.trust_anchor.contains_with_name(pub_key, name) {
            debug!(
                "validated dnskey with trust_anchor: {}, {dns_key}",
                rr.name(),
            );

            Proof::Secure
        } else {
            Proof::Bogus
        }
    }

    /// Verifies that a given RRSET is validly signed by any of the specified RRSIGs.
    ///
    /// Invalid RRSIGs will be ignored. RRSIGs will only be validated against DNSKEYs which can
    ///  be validated through a chain back to the `trust_anchor`. As long as one RRSIG is valid,
    ///  then the RRSET will be valid.
    ///
    /// # Returns
    ///
    /// On Ok, the set of (Proof, AdjustedTTL, and IndexOfRRSIG) is returned, where the index is the one of the RRSIG that validated
    ///   the Rrset
    ///
    /// # Panics
    ///
    /// This method should never be called to validate DNSKEYs, see `verify_dnskey_rrset` instead.
    ///  if a DNSKEY RRSET is passed into this method it will always panic.
    async fn verify_default_rrset(
        &self,
        context: &RrsetVerificationContext<'_>,
    ) -> Result<RrsetProof, ProofError> {
        let RrsetVerificationContext {
            query: original_query,
            rrset,
            current_time,
            options,
            mtl_ladders,
            dnskeys,
        } = context;

        // Ensure that this method is not misused
        if RecordType::DNSKEY == rrset.record_type() {
            panic!("DNSKEYs must be validated with verify_dnskey_rrset");
        }

        if rrset.rrsigs().is_empty() {
            // Decide if we're:
            //    1) "insecure", the zone has a valid NSEC for the DS record in the parent zone
            //    2) "bogus", the parent zone has a valid DS record, but the child zone didn't have the RRSIGs/DNSKEYs
            //       or the parent zone has a DS record without covering RRSIG records.
            if rrset.record_type() != RecordType::DS {
                let mut search_name = rrset.name().clone();
                if rrset.record_type() == RecordType::NSEC3 {
                    // No need to look for a zone cut at an NSEC3 owner name. Look at its parent
                    // instead, which ought to be a zone apex.
                    search_name = search_name.base_name();
                }

                // If this is the response to a DS query and the unsigned record is at or below
                // the queried name, searching for DS records from `search_name` would find the
                // same zone cut and issue the same DS query again, recursing until the maximum
                // request depth is exceeded. This happens with servers that answer DS queries
                // from the child zone, returning the child zone's SOA record instead of the
                // parent's. The only thing such a record can tell us is whether the parent zone
                // is insecure, so start the search at the parent of the queried name instead.
                if original_query.query_type == RecordType::DS
                    && original_query.name.zone_of(&search_name)
                {
                    search_name = original_query.name.base_name();
                }

                self.find_ds_records(search_name, *options).await?; // insecure will return early here
            }

            return Err(ProofError::new(
                Proof::Bogus,
                ProofErrorKind::RrsigsNotPresent {
                    name: rrset.name().clone(),
                    record_type: rrset.record_type(),
                },
            ));
        }

        // the record set is going to be shared across a bunch of futures, Arc for that.
        trace!(
            rrset_name = ?rrset.name(),
            rrset_type = ?rrset.record_type(),
            "default rrset validation",
        );

        // Any valid signature suffices by default. The opt-in policy rejects
        // classical alternatives only when authenticated DS data requires PQ.
        let verifications = rrset
            .rrsigs()
            .iter()
            .enumerate()
            .filter_map(|(i, rrsig)| {
                let rrsig = rrsig.try_borrow::<RRSIG>()?;
                if i > MAX_RRSIGS_PER_RRSET {
                    warn!("too many ({i}) RRSIGs for rrset {rrset:?}; skipping");
                    return None;
                }

                // RFC 4035 §5.3.1: signer must be an ancestor of (or equal to) the RRset owner
                if !rrsig.data().input().signer_name.zone_of(rrset.name()) {
                    warn!(
                        signer_name = %rrsig.data().input().signer_name,
                        rrset_name = %rrset.name(),
                        "RRSIG signer name is not in the same zone as the RRset; skipping",
                    );
                    return None;
                }

                let query =
                    Query::query(rrsig.data().input().signer_name.clone(), RecordType::DNSKEY);

                // Break verification cycle
                if query.name() == original_query.name()
                    && query.query_type() == original_query.query_type()
                {
                    warn!(
                        query_name = %query.name(),
                        query_type = %query.query_type(),
                        original_query_name = %original_query.name(),
                        original_query_type = %original_query.query_type(),
                        "stopping verification cycle in verify_default_rrset",
                    );
                    return None;
                }

                Some(
                    self.lookup_response_dnskeys(query.clone(), *options, dnskeys)
                        .then(move |result| async move { match result {
                            Ok(message) => {
                                // Report a failed signature as an error, so that select_ok()
                                // below tries the remaining RRSIGs.
                                match verify_rrsig_with_keys(
                                    &message,
                                    &rrsig,
                                    rrset,
                                    *current_time,
                                    &self.mtl_ladder_cache,
                                    mtl_ladders,
                                ) {
                                    Some(mut proof) => {
                                        if proof.proof.is_secure()
                                            && self.validation_policy == ValidationPolicy::RequireAdvertisedPostQuantum
                                            && !post_quantum_algorithm(rrsig.data().input().algorithm)
                                            && self
                                                .requires_pq_signature(
                                                    &rrsig.data().input().signer_name,
                                                    rrset,
                                                    *options,
                                                )
                                                .await?
                                        {
                                            return Err(pq_path_required(rrset));
                                        }
                                        proof.rrsig_index = Some(i);
                                        Ok(proof)
                                    }
                                    None => Err(ProofError::new(
                                        Proof::Bogus,
                                        ProofErrorKind::RrsigsUnverified {
                                            name: rrset.name().clone(),
                                            record_type: rrset.record_type(),
                                        },
                                    )),
                                }
                            }
                            Err(net) => Err(ProofError::new(
                                Proof::Bogus,
                                ProofErrorKind::Net { query, net },
                            )),
                        }}).boxed(),
                )
            })
            .collect::<Vec<_>>();

        // if there are no available verifications, then we are in a failed state.
        if verifications.is_empty() {
            return Err(ProofError::new(
                Proof::Bogus,
                ProofErrorKind::RrsigsNotPresent {
                    name: rrset.name().clone(),
                    record_type: rrset.record_type(),
                },
            ));
        }

        // as long as any of the verifications is good, then the RRSET is valid.
        let (proof, rest) = future::select_ok(verifications).await?;
        drop(rest);

        Ok(proof)
    }

    async fn lookup_response_dnskeys(
        &self,
        query: Query,
        options: DnsRequestOptions,
        cache: &Mutex<Vec<ResponseDnskeyEntry>>,
    ) -> Result<Arc<DnsResponse>, NetError> {
        let started = Instant::now();
        {
            let mut entries = cache.lock();
            let wall =
                SerialNumber::new(<H::Runtime as RuntimeProvider>::Timer::current_time() as u32);
            entries.retain(|entry| entry.is_live(wall, started));
            if let Some(entry) = entries.iter().find(|entry| entry.owner == query.name) {
                return Ok(Arc::clone(&entry.response));
            }
        }

        let response = Arc::new(self.lookup(query.clone(), options).first_answer().await?);
        if let Some(entry) = ResponseDnskeyEntry::from_response(&query.name, &response, started) {
            let mut entries = cache.lock();
            let now = Instant::now();
            let wall =
                SerialNumber::new(<H::Runtime as RuntimeProvider>::Timer::current_time() as u32);
            entries.retain(|entry| entry.is_live(wall, now));
            // Sibling signature futures may have completed the same lookup
            // while this one was pending. Keep the first published entry.
            if entry.is_live(wall, now)
                && entries.len() < 4
                && entries.iter().all(|entry| entry.owner != query.name)
            {
                entries.push(entry);
            }
        }
        Ok(response)
    }

    fn requires_pq_ds(&self, records: &[Record<DS>]) -> bool {
        self.validation_policy == ValidationPolicy::RequireAdvertisedPostQuantum
            && records.iter().any(|record| {
                record.proof.is_secure()
                    && post_quantum_algorithm(record.data.algorithm())
                    && record.data.digest_type().is_supported()
            })
    }

    async fn requires_pq_signature(
        &self,
        signer: &Name,
        rrset: &RecordSet,
        options: DnsRequestOptions,
    ) -> Result<bool, ProofError> {
        let owner = rrset.name();
        if self.validation_policy == ValidationPolicy::AnyValid || !signer.zone_of(owner) {
            return Ok(false);
        }

        if self.has_pq_trust_anchor(signer)
            || (!signer.is_root() && self.has_authenticated_pq_ds(signer, options).await?)
        {
            return Ok(true);
        }

        // DS and a parent's delegation NS RRset are parent-side data. Their
        // signatures must not be required to use the child's advertised PQ
        // key. A signer-zone PQ requirement above still applies to them.
        let parent_side_delegation = rrset.record_type() == RecordType::DS
            || (rrset.record_type() == RecordType::NS && owner != signer);
        let mut candidate = if parent_side_delegation {
            owner.base_name()
        } else {
            owner.clone()
        };
        // Check each suffix with an authenticated DS query. NS at a delegation
        // is not signed by the parent, so using it as a discovery hint would
        // let a missing NS answer hide a PQ DS signal.
        while candidate != *signer {
            if self.has_pq_trust_anchor(&candidate)
                || self.has_authenticated_pq_ds(&candidate, options).await?
            {
                return Ok(true);
            }
            candidate = candidate.base_name();
        }

        Ok(false)
    }

    fn has_pq_trust_anchor(&self, name: &Name) -> bool {
        let name = LowerName::from(name);
        [Algorithm::MLDSA44, Algorithm::MTLMLDSA44]
            .into_iter()
            .any(|algorithm| {
                self.trust_anchor
                    .contains_algorithm_with_name(algorithm, &name)
            })
    }

    async fn has_authenticated_pq_ds(
        &self,
        zone: &Name,
        options: DnsRequestOptions,
    ) -> Result<bool, ProofError> {
        // A parent-side DS at the apex of a locally anchored island cannot
        // authenticate through that island. Descendant DS queries, and DS
        // queries with a configured ancestor trust anchor, still use DNSSEC.
        if self
            .trust_anchor
            .is_isolated_named_anchor(&LowerName::from(zone))
        {
            return Ok(false);
        }

        if let Some(signals) = &self.ds_signals {
            let signal = signals.lock().get_mut(&LowerName::from(zone)).copied();
            if let Some(signal) = signal.filter(|signal| {
                let wall = SerialNumber::new(
                    <H::Runtime as RuntimeProvider>::Timer::current_time() as u32,
                );
                signal.is_live(wall, Instant::now())
            }) {
                return Ok(signal.requires_pq);
            }
        }

        // Inspect the authenticated DS signal using ordinary DNSSEC rules.
        // Applying this policy to the lookup itself would recursively ask
        // whether its parent-side DS and denial RRsets need the same signal.
        let query = Query::query(zone.clone(), RecordType::DS);
        let mut lookup = self.clone();
        lookup.validation_policy = ValidationPolicy::AnyValid;
        let response = lookup
            .send_for_validation(DnsRequest::from_query(query.clone(), options), true)
            .first_answer()
            .await;
        let response = match response {
            Ok(response) => response,
            Err(net) => {
                return Err(ProofError::new(
                    Proof::Bogus,
                    ProofErrorKind::Net { query, net },
                ));
            }
        };

        let mut requires_pq = false;
        for record in &response.answers {
            if record.name != *zone {
                continue;
            }
            let Some(ds) = record.try_borrow::<DS>() else {
                continue;
            };
            if record.proof.is_insecure() {
                continue;
            }
            if !record.proof.is_secure() {
                return Err(ProofError::ds_should_exist(zone.clone()));
            }
            requires_pq |= supported_pq_ds(ds.data());
        }

        Ok(requires_pq)
    }

    /// An internal function used to clone the handle, but maintain some information back to the
    ///  original handle, such as the request_depth such that infinite recursion does
    ///  not occur.
    fn clone_with_context(&self) -> Self {
        Self {
            handle: self.handle.clone(),
            trust_anchor: Arc::clone(&self.trust_anchor),
            request_depth: self.request_depth + 1,
            nsec3_soft_iteration_limit: self.nsec3_soft_iteration_limit,
            nsec3_hard_iteration_limit: self.nsec3_hard_iteration_limit,
            validation_cache: self.validation_cache.clone(),
            authenticated_cache: self.authenticated_cache.clone(),
            mtl_ladder_cache: Arc::clone(&self.mtl_ladder_cache),
            validation_policy: self.validation_policy,
            ds_signals: self.ds_signals.clone(),
        }
    }

    /// Get a reference to the underlying handle.
    pub fn inner(&self) -> &H {
        &self.handle
    }
    fn send_for_validation(
        &self,
        mut request: DnsRequest,
        inspect_ds_signal: bool,
    ) -> <Self as DnsHandle>::Response {
        // backstop
        if self.request_depth > request.options().max_request_depth {
            error!("exceeded max validation depth");
            return Box::pin(stream::once(future::err(NetError::from(
                "exceeded max validation depth",
            ))));
        }

        // dnssec only matters on queries.
        match request.op_code {
            OpCode::Query => {}
            _ => return Box::pin(self.handle.send(request)),
        }

        // This will fail on no queries, that is a very odd type of request, isn't it?
        // TODO: with mDNS there can be multiple queries
        let Some(query) = request.queries.first().cloned() else {
            return Box::pin(stream::once(future::err(NetError::from(
                "no query in request",
            ))));
        };

        let cache = self.authenticated_cache.as_ref().filter(|cache| {
            request.queries.len() == 1
                && matches!(query.query_type(), RecordType::DS | RecordType::DNSKEY)
                && cache.compatible(&self.trust_anchor, self.validation_policy)
        }).map(|cache| (cache.clone(), Instant::now()));
        if let Some((cache, started)) = &cache {
            let wall = SerialNumber::new(<H::Runtime as RuntimeProvider>::Timer::current_time() as u32);
            if let Some(response) = cache.get(&query, request.metadata.id, *started, wall) {
                return Box::pin(stream::once(future::ok(response)));
            }
        }
        let mut handle = self.clone_with_context();
        if self.request_depth == 0
            && self.validation_policy == ValidationPolicy::RequireAdvertisedPostQuantum
        {
            handle.ds_signals = Some(Arc::new(Mutex::new(LruCache::new(16))));
        }
        request.edns.get_or_insert_with(Edns::new).enable_dnssec();

        request.metadata.authentic_data = true;
        request.metadata.checking_disabled = false;
        let options = *request.options();

        Box::pin(self.handle.send(request).then(move |result| {
            let handle = handle.clone();
            let query = query.clone();
            let cache = cache.clone();
            async move {
                let result = handle
                    .verify_response(result, query.clone(), options, inspect_ds_signal)
                    .await;
                if let (Some((cache, started)), Ok(response)) = (cache, &result) {
                    let wall = SerialNumber::new(
                        <H::Runtime as RuntimeProvider>::Timer::current_time() as u32,
                    );
                    cache.insert(&query, response, started, Instant::now(), wall);
                }
                result
            }
        }))
    }
}

impl<H: DnsHandle> DnsHandle for DnssecDnsHandle<H> {
    type Response = Pin<Box<dyn Stream<Item = Result<DnsResponse, NetError>> + Send>>;
    type Runtime = H::Runtime;

    fn is_verifying_dnssec(&self) -> bool {
        true
    }

    fn send(&self, request: DnsRequest) -> Self::Response {
        self.send_for_validation(request, false)
    }
}

fn verify_rrsig_with_keys(
    dnskey_message: &DnsResponse,
    rrsig: &RecordRef<'_, RRSIG>,
    rrset: &RecordSet,
    current_time: u32,
    mtl_cache: &MtlLadderCache,
    mtl_ladders: &[RRSIG],
) -> Option<RrsetProof> {
    let mut tag_count = HashMap::<u16, usize>::new();

    if (rrset.record_type() == RecordType::NSEC || rrset.record_type() == RecordType::NSEC3)
        && rrset.name().num_labels() != rrsig.data().input().num_labels
    {
        warn!(
            rrset_name = ?rrset.name(),
            rrset_type = ?rrset.record_type(),
            "record signature claims to be expanded from a wildcard",
        );
        return None;
    }
    if rrset.record_type() == RecordType::NSEC3
        && rrset.name().base_name() != rrsig.data().input().signer_name
    {
        warn!(
            name = %rrset.name(),
            signer_name = %rrsig.data().input().signer_name,
            "NSEC3 record name is malformed"
        );
        return None;
    }

    // DNSKEYs were already validated by the inner query in the above lookup
    let dnskeys = dnskey_message.answers.iter().filter_map(|r| {
        let dnskey = r.try_borrow::<DNSKEY>()?;

        let tag = match dnskey.data().calculate_key_tag() {
            Ok(tag) => tag,
            Err(e) => {
                warn!("unable to calculate key tag: {e:?}; skipping key");
                return None;
            }
        };

        match tag_count.get_mut(&tag) {
            Some(n_keys) => {
                *n_keys += 1;
                if *n_keys > MAX_KEY_TAG_COLLISIONS {
                    warn!("too many ({n_keys}) DNSKEYs with key tag {tag}; skipping");
                    return None;
                }
            }
            None => _ = tag_count.insert(tag, 1),
        }

        Some(dnskey)
    });

    let mut all_insecure = None;
    for dnskey in dnskeys {
        match dnskey.proof() {
            Proof::Secure => {
                all_insecure = Some(false);
                if let Ok(proof) = verify_rrset_with_dnskey(
                    dnskey,
                    dnskey.proof(),
                    rrsig,
                    rrset,
                    current_time,
                    mtl_cache,
                    mtl_ladders,
                ) {
                    return Some(proof);
                }
            }
            Proof::Insecure => {
                all_insecure.get_or_insert(true);
            }
            _ => all_insecure = Some(false),
        }
    }

    if all_insecure.unwrap_or(false) {
        // inherit Insecure state
        Some(RrsetProof {
            proof: Proof::Insecure,
            adjusted_ttl: None,
            rrsig_index: None,
            mtl_signature: None,
        })
    } else {
        None
    }
}

/// Find the SOA record, if present, in the response and return its name.
///
/// Note that a SOA record may not be present in all responses that must be NSEC/NSEC3 validated.
/// See RFC 4035 B.4 - Referral to Signed Zone, B.5 Referral to Unsigned Zone, B.6 - Wildcard
/// Expansion, RFC 5155 B.3 - Referral to an Opt-Out Unsigned Zone, and B.4 - Wildcard Expansion.
fn find_soa_name(verified_message: &DnsResponse) -> Option<&Name> {
    for record in &verified_message.authorities {
        if record.record_type() == RecordType::SOA && record.proof == Proof::Secure {
            return Some(&record.name);
        }
    }

    None
}

/// This verifies a DNSKEY record against DS records from a secure delegation.
fn verify_dnskey(
    rr: &RecordRef<'_, DNSKEY>,
    ds_records: &[Record<DS>],
) -> Result<Proof, ProofError> {
    let key_rdata = rr.data();
    let key_tag = key_rdata.calculate_key_tag().map_err(|_| {
        ProofError::new(
            Proof::Insecure,
            ProofErrorKind::ErrorComputingKeyTag {
                name: rr.name().clone(),
            },
        )
    })?;
    let key_algorithm = key_rdata.algorithm();

    if !key_algorithm.is_supported() {
        return Err(ProofError::new(
            Proof::Insecure,
            ProofErrorKind::UnsupportedKeyAlgorithm,
        ));
    }

    // DS check if covered by DS keys
    let mut key_authentication_attempts = 0;
    for r in ds_records.iter().filter(|ds| ds.proof.is_secure()) {
        if r.data.algorithm() != key_algorithm {
            trace!(
                "skipping DS record due to algorithm mismatch, expected algorithm {}: ({}, {})",
                key_algorithm,
                r.name,
                r.data,
            );

            continue;
        }

        if r.data.key_tag() != key_tag {
            trace!(
                "skipping DS record due to key tag mismatch, expected tag {key_tag}: ({}, {})",
                r.name,
                r.data,
            );

            continue;
        }

        if &r.name != rr.name() {
            trace!(
                "skipping DS record due to name mismatch, expected name {}: ({}, {})",
                rr.name(),
                r.name,
                r.data
            );

            continue;
        }

        // Count the number of DS records with the same algorithm and key tag as this DNSKEY.
        // Ignore remaining DS records if there are too many key tag collisions. Doing so before
        // checking hashes or signatures protects us from KeyTrap denial of service attacks.
        key_authentication_attempts += 1;
        if key_authentication_attempts > MAX_KEY_TAG_COLLISIONS {
            warn!(
                key_tag,
                attempts = key_authentication_attempts,
                "too many DS records with same key tag; skipping"
            );
            continue;
        }

        if !r.data.covers(rr.name(), key_rdata).unwrap_or(false) {
            continue;
        }

        debug!(
            "validated dnskey ({}, {key_rdata}) with {} {}",
            rr.name(),
            r.name,
            r.data,
        );

        // If this key is valid, then it is secure
        return Ok(Proof::Secure);
    }

    trace!("bogus dnskey: {}", rr.name());
    Err(ProofError::new(
        Proof::Bogus,
        ProofErrorKind::DnsKeyHasNoDs {
            name: rr.name().clone(),
        },
    ))
}

/// Verifies the given SIG of the RRSET with the DNSKEY.
fn verify_rrset_with_dnskey(
    dnskey: RecordRef<'_, DNSKEY>,
    dnskey_proof: Proof,
    rrsig: &RecordRef<'_, RRSIG>,
    rrset: &RecordSet,
    current_time: u32,
    mtl_cache: &MtlLadderCache,
    mtl_ladders: &[RRSIG],
) -> Result<RrsetProof, ProofError> {
    match dnskey_proof {
        Proof::Secure => (),
        proof => {
            debug!("insecure dnskey {} {}", dnskey.name(), dnskey.data());
            return Err(ProofError::new(
                proof,
                ProofErrorKind::InsecureDnsKey {
                    name: dnskey.name().clone(),
                    key_tag: rrsig.data().input().key_tag,
                },
            ));
        }
    }

    if dnskey.data().revoke() {
        debug!("revoked dnskey {} {}", dnskey.name(), dnskey.data());
        return Err(ProofError::new(
            Proof::Bogus,
            ProofErrorKind::DnsKeyRevoked {
                name: dnskey.name().clone(),
                key_tag: rrsig.data().input().key_tag,
            },
        ));
    } // TODO: does this need to be validated? RFC 5011
    if !dnskey.data().zone_key() {
        return Err(ProofError::new(
            Proof::Bogus,
            ProofErrorKind::NotZoneDnsKey {
                name: dnskey.name().clone(),
                key_tag: rrsig.data().input().key_tag,
            },
        ));
    }
    if dnskey.data().algorithm() != rrsig.data().input().algorithm {
        return Err(ProofError::new(
            Proof::Bogus,
            ProofErrorKind::AlgorithmMismatch {
                rrsig: rrsig.data().input().algorithm,
                dnskey: dnskey.data().algorithm(),
            },
        ));
    }

    let validity = RrsigValidity::check(*rrsig, rrset, dnskey, current_time);
    if !matches!(validity, RrsigValidity::ValidRrsig) {
        // TODO better error handling when the error payload is not immediately discarded by
        // the caller
        return Err(ProofError::new(
            Proof::Bogus,
            ProofErrorKind::Msg(format!("{validity:?}")),
        ));
    }

    let verified = if dnskey.data().algorithm() == Algorithm::MTLMLDSA44 {
        TBS::from_input(
            rrset.name(),
            rrset.dns_class(),
            rrsig.data().input(),
            rrset.records(false),
        )
        .and_then(|message| {
            let key = dnskey.data().key()?;
            mtl_cache.verify(
                message.as_ref(),
                rrsig.data(),
                key.public_bytes(),
                mtl_ladders,
            )
        })
    } else {
        dnskey
            .data()
            .verify_rrsig(
                rrset.name(),
                rrset.dns_class(),
                rrsig.data(),
                rrset.records(false),
            )
            .map(|_| None)
    };
    verified
        .map(|mtl_signature| {
            if let Some(record) = rrset.record() {
                debug!(
                    rrset_name = ?rrset.name(),
                    rrset_type = ?rrset.record_type(),
                    dnskey_name = ?dnskey.name(),
                    dnskey_data = ?dnskey.data(),
                    "validated rrset with dnskey",
                );
                RrsetProof {
                    proof: Proof::Secure,
                    adjusted_ttl: Some(rrsig.data().authenticated_ttl(record, current_time)),
                    rrsig_index: None,
                    mtl_signature,
                }
            } else {
                debug!(
                    rrset_name = ?rrset.name(),
                    rrset_type = ?rrset.record_type(),
                    "unable to validate record: no record in rrset",
                );
                RrsetProof {
                    proof: Proof::Bogus,
                    adjusted_ttl: None,
                    rrsig_index: None,
                    mtl_signature: None,
                }
            }
        })
        .map_err(|e| {
            debug!(
                rrset_name = ?rrset.name(),
                rrset_type = ?rrset.record_type(),
                dnskey_name = ?dnskey.name(),
                dnskey_data = ?dnskey.data(),
                "failed rrset validation",
            );
            ProofError::new(
                Proof::Bogus,
                ProofErrorKind::DnsKeyVerifyRrsig {
                    name: dnskey.name().clone(),
                    key_tag: rrsig.data().input().key_tag,
                    error: e,
                },
            )
        })
}

#[derive(Clone, Copy, Debug)]
enum RrsigValidity {
    /// RRSIG has already expired
    ExpiredRrsig,
    /// RRSIG is valid
    ValidRrsig,
    /// DNSKEY does not match RRSIG
    WrongDnskey,
    /// RRSIG does not match RRset
    WrongRrsig,
}

impl RrsigValidity {
    // see section 5.3.1 of RFC4035 "Checking the RRSIG RR Validity"
    fn check(
        rrsig: RecordRef<'_, RRSIG>,
        rrset: &RecordSet,
        dnskey: RecordRef<'_, DNSKEY>,
        current_time: u32,
    ) -> Self {
        let Ok(dnskey_key_tag) = dnskey.data().calculate_key_tag() else {
            return Self::WrongDnskey;
        };

        let current_time = SerialNumber::new(current_time);
        let sig_input = rrsig.data().input();
        if !(
            // "The RRSIG RR and the RRset MUST have the same owner name and the same class"
            rrsig.name() == rrset.name() &&
            rrsig.dns_class() == rrset.dns_class() &&

            // "The RRSIG RR's Signer's Name field MUST be the name of the zone that contains the RRset"
            sig_input.signer_name.zone_of(rrset.name()) &&

            // "The RRSIG RR's Type Covered field MUST equal the RRset's type"
            sig_input.type_covered == rrset.record_type() &&

            // "The number of labels in the RRset owner name MUST be greater than or equal to the value
            // in the RRSIG RR's Labels field"
            rrset.name().num_labels() >= sig_input.num_labels
        ) {
            return Self::WrongRrsig;
        }

        // Section 3.1.5 of RFC4034 states that 'all comparisons involving these fields MUST use
        // "Serial number arithmetic", as defined in RFC1982'
        if !(
            // "The validator's notion of the current time MUST be less than or equal to the time listed
            // in the RRSIG RR's Expiration field"
            current_time <= sig_input.sig_expiration &&

            // "The validator's notion of the current time MUST be greater than or equal to the time
            // listed in the RRSIG RR's Inception field"
            current_time >= sig_input.sig_inception
        ) {
            return Self::ExpiredRrsig;
        }

        if !(
            // "The RRSIG RR's Signer's Name, Algorithm, and Key Tag fields MUST match the owner name,
            // algorithm, and key tag for some DNSKEY RR in the zone's apex DNSKEY RRset"
            &sig_input.signer_name == dnskey.name() &&
            sig_input.algorithm == dnskey.data().algorithm() &&
            sig_input.key_tag == dnskey_key_tag &&
            // "The matching DNSKEY RR MUST be present in the zone's apex DNSKEY RRset, and MUST have the
            // Zone Flag bit (DNSKEY RDATA Flag bit 7) set"
            dnskey.data().zone_key()
        ) {
            return Self::WrongDnskey;
        }

        Self::ValidRrsig
    }
}

#[derive(Clone)]
struct RrsetProof {
    proof: Proof,
    adjusted_ttl: Option<u32>,
    rrsig_index: Option<usize>,
    mtl_signature: Option<Vec<u8>>,
}

impl RrsetProof {
    // Apply RFC 4035 §5.3.3 before storing a verdict and again on every hit.
    // The validation key deliberately ignores received TTLs.
    fn limit_to_received_ttls(mut self, cx: &RrsetVerificationContext<'_>) -> Self {
        self.adjusted_ttl = self.adjusted_ttl.map(|ttl| {
            let signature = self.rrsig_index.and_then(|i| cx.rrset.rrsigs().get(i));
            let ttl = cx
                .rrset
                .records(false)
                .chain(signature)
                .fold(ttl, |limit, record| limit.min(record.ttl));
            match (
                signature.and_then(|r| r.try_borrow::<RRSIG>()),
                cx.rrset.record(),
            ) {
                (Some(sig), Some(record)) => {
                    ttl.min(sig.data().authenticated_ttl(record, cx.current_time))
                }
                _ => ttl,
            }
        });
        self
    }
}

#[derive(Clone, Copy)]
struct AuthenticatedDsSignal {
    requires_pq: bool,
    expires_at: Instant,
    inception: SerialNumber,
    expiration: SerialNumber,
}

impl AuthenticatedDsSignal {
    fn from_response(response: &DnsResponse, zone: &Name, started: Instant) -> Option<Self> {
        if response.response_code != ResponseCode::NoError || response.truncation {
            return None;
        }

        let mut requires_pq = false;
        let mut ds_ttl = None::<u32>;
        let mut signature = None;
        for record in &response.answers {
            if &record.name != zone {
                return None;
            }
            match &record.data {
                RData::DNSSEC(DNSSECRData::DS(ds)) if record.proof.is_secure() => {
                    requires_pq |= supported_pq_ds(ds);
                    ds_ttl = Some(ds_ttl.map_or(record.ttl, |ttl| ttl.min(record.ttl)));
                }
                RData::DNSSEC(DNSSECRData::RRSIG(sig))
                    if sig.input().type_covered == RecordType::DS =>
                {
                    if record.proof.is_secure() {
                        signature = Some((sig.input(), record.ttl));
                    }
                }
                _ => return None,
            }
        }

        let (sig, sig_ttl) = signature?;
        // The signed answer can spend part of its TTL waiting for parent
        // authentication, so measure the reuse window from lookup start.
        let ttl = ds_ttl?.min(sig_ttl).min(sig.original_ttl);
        Some(Self {
            requires_pq,
            expires_at: started + Duration::from_secs(ttl.into()),
            inception: sig.sig_inception,
            expiration: sig.sig_expiration,
        })
    }

    fn is_live(self, wall: SerialNumber, now: Instant) -> bool {
        now < self.expires_at && wall >= self.inception && wall < self.expiration
    }
}

#[derive(Clone)]
#[allow(clippy::type_complexity)]
struct ValidationCache {
    inner: Arc<Mutex<LruCache<ValidationCacheKey, (Instant, Result<RrsetProof, ProofError>)>>>,
    capacity: usize,
    negative_ttl: Option<RangeInclusive<Duration>>,
    positive_ttl: Option<RangeInclusive<Duration>>,
}

impl ValidationCache {
    fn new(capacity: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(LruCache::new(capacity))),
            capacity,
            negative_ttl: Some(Duration::from_secs(1)..=BOGUS_CACHE_TTL),
            positive_ttl: None,
        }
    }

    fn snapshot(&self) -> ValidationCacheSnapshot {
        ValidationCacheSnapshot {
            entries: self.inner.try_lock().map(|cache| cache.len()),
            capacity: self.capacity,
        }
    }

    fn get(
        &self,
        key: &ValidationCacheKey,
        context: &RrsetVerificationContext<'_>,
    ) -> Option<Result<RrsetProof, ProofError>> {
        let (ttl, mut cached) = self.inner.lock().get_mut(key)?.clone();
        let now = Instant::now();
        if now < ttl {
            if let Ok(proof) = &mut cached {
                // A monotonic deadline cannot detect a wall-clock jump.
                if let Some(index) = proof.rrsig_index {
                    let sig = context.rrset.rrsigs().get(index)?.try_borrow::<RRSIG>()?;
                    let wall = SerialNumber::new(context.current_time);
                    let input = sig.data().input();
                    if !(wall >= input.sig_inception && wall < input.sig_expiration) {
                        return None;
                    }
                }
                let remaining = u32::try_from(ttl.duration_since(now).as_secs()).unwrap_or(u32::MAX);
                proof.adjusted_ttl = proof.adjusted_ttl.map(|value| value.min(remaining));
            }
            debug!(
                name = ?context.rrset.name(),
                record_type = ?context.rrset.record_type(),
                "returning cached DNSSEC validation",
            );
            Some(cached.map(|proof| proof.limit_to_received_ttls(context)))
        } else {
            debug!(
                name = ?context.rrset.name(),
                record_type = ?context.rrset.record_type(),
                "cached DNSSEC validation expired"
            );
            None
        }
    }

    fn insert(
        &self,
        proof: Result<RrsetProof, ProofError>,
        key: ValidationCacheKey,
        cx: &RrsetVerificationContext<'_>,
    ) {
        debug!(
            name = ?cx.rrset.name(),
            record_type = ?cx.rrset.record_type(),
            "inserting DNSSEC validation cache entry",
        );

        let Some(record) = cx.rrset.record() else {
            debug!(
                name = ?cx.rrset.name(),
                record_type = ?cx.rrset.record_type(),
                "unable to insert cache entry - no record in rrset",
            );
            return;
        };
        let mut ttl = Duration::from_secs(record.ttl.into());

        let (mut min, mut max) = (Duration::from_secs(0), Duration::from_secs(u64::MAX));
        match &proof {
            Ok(proof) => {
                if let Some(positive_bounds) = self.positive_ttl.clone() {
                    (min, max) = positive_bounds.into_inner();
                }
                if let Some(adjusted_ttl) = proof.adjusted_ttl {
                    ttl = Ord::min(ttl, Duration::from_secs(adjusted_ttl.into()));
                    // An operator floor must never overrule a signed lifetime.
                    min = min.min(ttl);
                    if ttl.is_zero() {
                        return;
                    }
                }
            }
            Err(_) => {
                if let Some(negative_bounds) = self.negative_ttl.clone() {
                    (min, max) = negative_bounds.into_inner();
                }
                ttl = Ord::min(ttl, BOGUS_CACHE_TTL);
            }
        };

        self.inner
            .lock()
            .insert(key, (Instant::now() + ttl.clamp(min, max), proof));
    }
}

#[derive(Clone, Copy)]
enum RrsetSection {
    Answer { inspect_ds_signal: bool },
    Other,
}

struct ResponseProofs {
    mtl_ladders: Arc<[RRSIG]>,
    // Scoped to one upstream response and its validation options. Nested
    // responses have independent tables. No pending or failed lookup is stored.
    dnskeys: Mutex<Vec<ResponseDnskeyEntry>>,
}

struct ResponseDnskeyEntry {
    owner: Name,
    expires: Instant,
    inception: SerialNumber,
    expiration: SerialNumber,
    response: Arc<DnsResponse>,
}

impl ResponseDnskeyEntry {
    fn from_response(owner: &Name, response: &Arc<DnsResponse>, started: Instant) -> Option<Self> {
        // Bound retention to a few small, signed DNSKEY answers. Usable
        // responses outside these bounds still go through normal verification.
        if response.response_code != ResponseCode::NoError
            || response.truncation
            || response.as_buffer().len() > 16 * 1024
        {
            return None;
        }
        let mut key_ttl = None::<u32>;
        let mut signature = None;
        for record in &response.answers {
            if &record.name != owner {
                return None;
            }
            match &record.data {
                RData::DNSSEC(DNSSECRData::DNSKEY(_)) if record.proof.is_secure() => {
                    key_ttl = Some(key_ttl.map_or(record.ttl, |ttl| ttl.min(record.ttl)));
                }
                RData::DNSSEC(DNSSECRData::RRSIG(sig))
                    if sig.input().type_covered == RecordType::DNSKEY =>
                {
                    if record.proof.is_secure() {
                        signature = Some((sig.input(), record.ttl));
                    }
                }
                _ => return None,
            }
        }
        let (sig, sig_ttl) = signature?;
        let ttl = key_ttl?.min(sig_ttl).min(sig.original_ttl);
        Some(Self {
            owner: owner.clone(),
            expires: started + Duration::from_secs(ttl.into()),
            inception: sig.sig_inception,
            expiration: sig.sig_expiration,
            response: Arc::clone(response),
        })
    }

    fn is_live(&self, wall: SerialNumber, now: Instant) -> bool {
        now < self.expires && wall >= self.inception && wall < self.expiration
    }
}

struct RrsetVerificationContext<'a> {
    query: &'a Query,
    rrset: &'a RecordSet,
    options: DnsRequestOptions,
    current_time: u32,
    mtl_ladders: &'a Arc<[RRSIG]>,
    dnskeys: &'a Mutex<Vec<ResponseDnskeyEntry>>,
}

impl<'a> RrsetVerificationContext<'a> {
    // Build a cache lookup key based on the query, rrset, and rrsigs contents, minus the TTLs
    // for each, since the recursor cache will return an adjusted TTL for each request and
    // cause cache misses.
    fn key(&self, policy: ValidationPolicy) -> ValidationCacheKey {
        let mut hasher = DefaultHasher::new();
        policy.hash(&mut hasher);
        self.query.name().hash(&mut hasher);
        self.query.query_class().hash(&mut hasher);
        self.query.query_type().hash(&mut hasher);
        self.rrset.name().hash(&mut hasher);
        self.rrset.dns_class().hash(&mut hasher);
        self.rrset.record_type().hash(&mut hasher);

        for rec in self.rrset.records(true) {
            rec.name.hash(&mut hasher);
            rec.dns_class.hash(&mut hasher);
            rec.data.hash(&mut hasher);
        }

        let mtl_ladders = if self.rrset.rrsigs().iter().any(|record| {
            record.try_borrow::<RRSIG>().is_some_and(|sig| {
                sig.data().input().algorithm == Algorithm::MTLMLDSA44
                    && !mtl_has_signed_ladder(sig.data().sig())
            })
        }) {
            Arc::clone(self.mtl_ladders)
        } else {
            Arc::from([])
        };
        mtl_ladders.hash(&mut hasher);
        ValidationCacheKey {
            policy,
            mtl_ladders,
            hash: hasher.finish(),
            query: self.query.clone(),
            rrset_name: self.rrset.name().clone(),
            rrset_type: self.rrset.record_type(),
            records: self.rrset.records(true).cloned().collect(),
        }
    }
}

#[derive(Eq, PartialEq)]
struct ValidationCacheKey {
    policy: ValidationPolicy,
    hash: u64,
    query: Query,
    rrset_name: Name,
    rrset_type: RecordType,
    records: Vec<Record>,
    mtl_ladders: Arc<[RRSIG]>,
}

impl Hash for ValidationCacheKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.hash.hash(state);
    }
}

fn authenticated_ds_alias(query: &Query, answers: &[Record]) -> bool {
    let owner = query.name();
    let at_owner = || answers.iter().filter(|record| &record.name == owner);
    let mut aliases = at_owner().filter(|record| record.record_type() == RecordType::CNAME);
    aliases
        .next()
        .is_some_and(|alias| alias.proof == Proof::Secure)
        && aliases.next().is_none()
        && !at_owner().any(|record| record.record_type() == RecordType::DS)
        && at_owner().any(|record| {
            record.proof == Proof::Secure
                && record.try_borrow::<RRSIG>().is_some_and(|sig| {
                    sig.data().input().type_covered == RecordType::CNAME
                        && sig.data().input().num_labels == owner.num_labels()
                })
        })
}

/// Return the terminal question for an unambiguous bounded CNAME chain. Each
/// hop must be secure or provably insecure. An insecure hop keeps its proof
/// status when the signed denial at the target verifies.
fn negative_alias_target(query: &Query, message: &DnsResponse) -> Option<Query> {
    if matches!(
        query.query_type(),
        RecordType::CNAME | RecordType::ANY | RecordType::DS | RecordType::DNSKEY
    ) || !matches!(
        message.response_code,
        ResponseCode::NXDomain | ResponseCode::NoError
    ) || message.answers.is_empty()
        || message.answers.len() > 32
        || find_soa_name(message).is_none()
    {
        return None;
    }
    let mut aliases = Vec::new();
    for record in &message.answers {
        match &record.data {
            RData::CNAME(target)
                if matches!(record.proof, Proof::Secure | Proof::Insecure) && aliases.len() < 8 =>
            {
                aliases.push((&record.name, &target.0));
            }
            RData::DNSSEC(DNSSECRData::RRSIG(sig))
                if sig.input().type_covered == RecordType::CNAME => {}
            _ => return None,
        }
    }
    if aliases.is_empty() {
        return None;
    }
    let mut name = query.name();
    for _ in 0..aliases.len() {
        let mut next = aliases.iter().filter(|(owner, _)| *owner == name);
        let target = next.next()?.1;
        if next.next().is_some() {
            return None;
        }
        name = target;
    }
    if aliases.iter().any(|(owner, _)| *owner == name) {
        return None;
    }
    let mut terminal = query.clone();
    terminal.set_name(name.clone());
    Some(terminal)
}

/// Verifies NSEC records
///
/// ```text
/// RFC 4035             DNSSEC Protocol Modifications            March 2005
///
/// 5.4.  Authenticated Denial of Existence
///
///  A resolver can use authenticated NSEC RRs to prove that an RRset is
///  not present in a signed zone.  Security-aware name servers should
///  automatically include any necessary NSEC RRs for signed zones in
///  their responses to security-aware resolvers.
///
///  Denial of existence is determined by the following rules:
///
///  o  If the requested RR name matches the owner name of an
///     authenticated NSEC RR, then the NSEC RR's type bit map field lists
///     all RR types present at that owner name, and a resolver can prove
///     that the requested RR type does not exist by checking for the RR
///     type in the bit map.  If the number of labels in an authenticated
///     NSEC RR's owner name equals the Labels field of the covering RRSIG
///     RR, then the existence of the NSEC RR proves that wildcard
///     expansion could not have been used to match the request.
///
///  o  If the requested RR name would appear after an authenticated NSEC
///     RR's owner name and before the name listed in that NSEC RR's Next
///     Domain Name field according to the canonical DNS name order
///     defined in [RFC4034], then no RRsets with the requested name exist
///     in the zone.  However, it is possible that a wildcard could be
///     used to match the requested RR owner name and type, so proving
///     that the requested RRset does not exist also requires proving that
///     no possible wildcard RRset exists that could have been used to
///     generate a positive response.
///
///  In addition, security-aware resolvers MUST authenticate the NSEC
///  RRsets that comprise the non-existence proof as described in Section
///  5.3.
///
///  To prove the non-existence of an RRset, the resolver must be able to
///  verify both that the queried RRset does not exist and that no
///  relevant wildcard RRset exists.  Proving this may require more than
///  one NSEC RRset from the zone.  If the complete set of necessary NSEC
///  RRsets is not present in a response (perhaps due to message
///  truncation), then a security-aware resolver MUST resend the query in
///  order to attempt to obtain the full collection of NSEC RRs necessary
///  to verify the non-existence of the requested RRset.  As with all DNS
///  operations, however, the resolver MUST bound the work it puts into
///  answering any particular query.
///
///  Since a validated NSEC RR proves the existence of both itself and its
///  corresponding RRSIG RR, a validator MUST ignore the settings of the
///  NSEC and RRSIG bits in an NSEC RR.
/// ```
fn verify_nsec(
    query: &Query,
    soa_name: Option<&Name>,
    response_code: ResponseCode,
    answers: &[Record],
    nsecs: &[(&Name, &NSEC)],
) -> Proof {
    // TODO: consider converting this to Result, and giving explicit reason for the failure

    let nsec1_yield =
        |proof: Proof, msg: &str| -> Proof { proof_log_yield(proof, query, "nsec1", msg) };

    // A negative proof must come from the zone identified by the response
    // SOA. A separately authenticated NSEC from a parent or sibling zone does
    // not establish nonexistence in that zone's child.
    let matching_zone_nsecs: Vec<_> = nsecs
        .iter()
        .copied()
        .filter(|(owner, data)| {
            soa_name.is_none_or(|soa| {
                soa.zone_of(owner) && soa.zone_of(data.next_domain_name())
            })
        })
        .collect();
    let nsecs = matching_zone_nsecs.as_slice();

    if response_code != ResponseCode::NXDomain && response_code != ResponseCode::NoError {
        return nsec1_yield(Proof::Bogus, "unsupported response code");
    }

    // The SOA name, if present, must be an ancestor of the query name.  If a SOA is present,
    // we'll use that as the starting value for next_closest_encloser, otherwise, fall back to
    // the parent of the query name.
    let mut next_closest_encloser = if let Some(soa_name) = soa_name {
        if !soa_name.zone_of(query.name()) {
            return nsec1_yield(Proof::Bogus, "SOA record is for the wrong zone");
        }
        soa_name.clone()
    } else {
        query.name().base_name()
    };

    let have_answer = answers.iter().any(|record| {
        record.name == query.name
            && (record.record_type() == RecordType::CNAME
                || record.record_type() == query.query_type)
    });

    // For a no data response with a directly matching NSEC record, we just need to verify the NSEC
    // type set does not contain the query type or CNAME.
    if let Some((_, nsec_data)) = nsecs.iter().find(|(name, _)| query.name() == *name) {
        // RFC 4035 §5.4: a validated NSEC proves that both the NSEC RRset and its
        // corresponding RRSIG RRset exist. Their type-bitmap bits must not be used
        // to authenticate NODATA for either type.
        if matches!(query.query_type(), RecordType::NSEC | RecordType::RRSIG) {
            return nsec1_yield(
                Proof::Bogus,
                "an exact validated NSEC proves NSEC and RRSIG exist",
            );
        }

        let types = nsec_data.type_set();
        return if types.contains(query.query_type()) || types.contains(RecordType::CNAME) {
            nsec1_yield(Proof::Bogus, "direct match, record type should be present")
        } else if query.query_type() != RecordType::DS && nsec_data.is_ancestor_delegation() {
            // RFC 6840 §4.1: a parent-side NSEC at the cut only authenticates the
            // absence of DS at that owner; it cannot deny other types there.
            nsec1_yield(Proof::Bogus, "direct match is an ancestor-delegation NSEC")
        } else if query.query_type == RecordType::DS
            && nsec_data.type_set().contains(RecordType::SOA)
        {
            // RFC 4035 §5.2: "A security-aware resolver MUST use the parent NSEC RR when attempting
            // to prove that a DS RRset does not exist."
            nsec1_yield(
                Proof::Bogus,
                "direct match for DS query is an NSEC record from the child side of the zone cut",
            )
        } else if response_code == ResponseCode::NoError && !have_answer {
            nsec1_yield(Proof::Secure, "direct match")
        } else {
            nsec1_yield(
                Proof::Bogus,
                "nxdomain response or answers present when direct match exists",
            )
        };
    }

    let Some((covering_nsec_name, covering_nsec_data)) =
        find_nsec_covering_record(query.name(), nsecs)
    else {
        return nsec1_yield(
            Proof::Bogus,
            "no NSEC record matches or covers the query name",
        );
    };

    // RFC 4035 §3.1.3.2 / §5.4 / RFC 8020 §3.1: a next-domain below the
    // query name puts the query name on the path from owner to next, so
    // it exists as an empty non-terminal. NODATA is correct, NXDOMAIN
    // contradicts the proof. Skip the wrap-around NSEC (next is the
    // apex) and wildcard expansion (have_answer needs the full
    // closest-encloser proof).
    let covering_next = covering_nsec_data.next_domain_name();
    if !have_answer && Some(covering_next) != soa_name && query.name.zone_of(covering_next) {
        return if response_code == ResponseCode::NXDomain {
            nsec1_yield(Proof::Bogus, "NXDOMAIN at proven empty non-terminal")
        } else {
            nsec1_yield(Proof::Secure, "empty non-terminal NODATA")
        };
    }

    // Identify the names that exist (including names of empty non terminals) that are parents of
    // the query name. Pick the longest such name, because wildcard synthesis would start looking
    // for a wildcard record there.
    for seed_name in [covering_nsec_name, covering_nsec_data.next_domain_name()] {
        let mut candidate_name = seed_name.clone();
        while candidate_name.num_labels() > next_closest_encloser.num_labels() {
            if &candidate_name != query.name() && candidate_name.zone_of(query.name()) {
                next_closest_encloser = candidate_name;
                break;
            }
            candidate_name = candidate_name.base_name();
        }
    }

    let Ok(wildcard_name) = next_closest_encloser.prepend_label("*") else {
        // This fails if the prepended label is invalid or if the wildcard name would be too long.
        // However, we already know that the query name is not too long. The next closest enclosing
        // name must be strictly shorter than the query name, since we know that there is no NSEC
        // record matching the query name. Thus the query name must be as long or longer than this
        // wildcard name we are trying to construct, because we removed at least one label from the
        // query name, and tried to add a single-byte label. This error condition should thus be
        // unreachable.
        return nsec1_yield(Proof::Bogus, "unreachable error constructing wildcard name");
    };

    debug!(%wildcard_name, "looking for NSEC for wildcard");

    // Identify the name of wildcard used to generate the response.  This will be used to prove that no closer matches
    // exist between the query name and the wildcard.
    let wildcard_base_name = if have_answer {
        // For wildcard expansion responses, identify an RRSIG that:
        // 1) Is a wildcard RRSIG (fewer rrsig labels than owner name labels) and is not longer than the query name.
        // 2) Is a parent of the query name
        //
        // There should be only one of these, but if there are multiple, we'll pick the one with the fewest labels (the harder of the
        // provided RRSIGs to validate, since more names have to be covered as a result.)
        answers
            .iter()
            .filter_map(|r| {
                if r.proof != Proof::Secure {
                    debug!(name = ?r.name, "ignoring RRSIG with insecure proof for wildcard_base_name");
                    return None;
                }

                let RData::DNSSEC(DNSSECRData::RRSIG(rrsig)) = &r.data else {
                    return None;
                };

                let rrsig_labels = rrsig.input().num_labels;
                if rrsig_labels >= r.name.num_labels() || rrsig_labels >= query.name().num_labels() {
                    debug!(name = ?r.name, labels = ?r.name.num_labels(), rrsig_labels, "ignoring RRSIG for wildcard base name rrsig_labels >= labels");
                    return None;
                }

                let trimmed_name = r.name.trim_to(rrsig_labels as usize);
                if !trimmed_name.zone_of(query.name()) {
                    debug!(name = ?r.name, query_name = ?query.name(), "ignoring RRSIG for wildcard base name: RRSIG wildcard labels not a parent of query name");
                    return None;
                }

                Some((rrsig_labels, trimmed_name.prepend_label("*").ok()?))
            }).min_by_key(|(labels, _)| *labels)
            .map(|(_, name)| name)
    } else {
        // For no data responses, we have to recover the base name from a wildcard NSEC record as there are no answer RRSIGs present.
        nsecs
            .iter()
            .filter(|(name, _)| name.is_wildcard() && name.base_name().zone_of(query.name()))
            .min_by_key(|(name, _)| name.num_labels())
            .map(|(name, _)| (*name).clone())
    };

    match find_nsec_covering_record(&wildcard_name, nsecs) {
        // For NXDomain responses, we've already proved the record does not exist. Now we just need to prove
        // the wildcard name is covered.
        Some((_, _)) if response_code == ResponseCode::NXDomain && !have_answer => {
            nsec1_yield(Proof::Secure, "no direct match, no wildcard")
        }
        // For wildcard expansion responses, we need to prove there are no closer matches and no exact match.
        // (RFC 4035 5.3.4 and B.6/C.6)
        Some((_, _))
            if response_code == ResponseCode::NoError
                && have_answer
                && no_closer_matches(
                    query.name(),
                    soa_name,
                    nsecs,
                    wildcard_base_name.as_ref(),
                )
                && find_nsec_covering_record(query.name(), nsecs).is_some() =>
        {
            nsec1_yield(
                Proof::Secure,
                "no direct match, covering wildcard present for wildcard expansion response",
            )
        }
        // For wildcard no data responses, we need to prove a wildcard matching wildcard_name does not contain
        // the requested record type and that no closer match exists. (RFC 4035 3.1.3.4 and B.7/C.7)
        None if !have_answer
            && response_code == ResponseCode::NoError
            && nsecs.iter().any(|(name, nsec_data)| {
                name == &&wildcard_name
                    && !nsec_data.type_set().contains(query.query_type())
                    && !nsec_data.type_set().contains(RecordType::CNAME)
                    && no_closer_matches(query.name(), soa_name, nsecs, wildcard_base_name.as_ref())
            }) =>
        {
            nsec1_yield(Proof::Secure, "no direct match, covering wildcard present")
        }
        _ => nsec1_yield(
            Proof::Bogus,
            "no NSEC record matches or covers the wildcard name",
        ),
    }
}

// Prove that no closer name exists between the query name and wildcard_base_name
fn no_closer_matches(
    query_name: &Name,
    soa: Option<&Name>,
    nsecs: &[(&'_ Name, &'_ NSEC)],
    wildcard_base_name: Option<&Name>,
) -> bool {
    let Some(wildcard_base_name) = wildcard_base_name else {
        return false;
    };

    // If the SOA name is present, the query name and wildcard base name must be children of it.
    if let Some(soa) = soa {
        if !soa.zone_of(wildcard_base_name) {
            debug!(%wildcard_base_name, %soa, "wildcard_base_name is not a child of SOA");
            return false;
        }

        if !soa.zone_of(query_name) {
            debug!(%query_name, %soa, "query_name is not a child of SOA");
            return false;
        }
    }

    if wildcard_base_name.num_labels() > query_name.num_labels() {
        debug!(%wildcard_base_name, %query_name, "wildcard_base_name cannot have more labels than query_name");
        return false;
    }

    // The query name must be a child of the wildcard (minus the *)
    if !wildcard_base_name.base_name().zone_of(query_name) {
        debug!(%wildcard_base_name, %query_name, "query_name is not a child of wildcard_name");
        return false;
    }

    // Verify that an appropriate proof exists for each wildcard between query.name() and wildcard_base_name.
    let mut name = query_name.base_name();
    while name.num_labels() > wildcard_base_name.num_labels() {
        let Ok(wildcard) = name.prepend_label("*") else {
            return false;
        };

        if find_nsec_covering_record(&wildcard, nsecs).is_none() {
            debug!(%wildcard, %name, ?nsecs, "covering record does not exist for name");
            return false;
        }

        name = name.base_name();
    }

    true
}

/// Find the NSEC record covering `test_name`, if any.
///
/// A zone-wrap NSEC (the last record in the zone) is detected by checking
/// that `next_domain_name <= nsec_name`, which is an intrinsic property of
/// the NSEC chain and does not depend on the SOA owner name.
fn find_nsec_covering_record<'a>(
    test_name: &Name,
    nsecs: &[(&'a Name, &'a NSEC)],
) -> Option<(&'a Name, &'a NSEC)> {
    nsecs.iter().copied().find(|(nsec_name, nsec_data)| {
        // RFC 6840 §4.1: a parent-side NSEC at the cut MUST NOT be used to
        // assume nonexistence of any name below the cut.
        if nsec_data.blocks_descendant_denial() && nsec_name.zone_of(test_name) {
            return false;
        }

        let next_domain_name = nsec_data.next_domain_name();
        test_name > nsec_name
            && (test_name < next_domain_name
                || next_domain_name <= nsec_name && next_domain_name.zone_of(test_name))
    })
}

/// Logs a debug message and yields a Proof type for return
pub(super) fn proof_log_yield(
    proof: Proof,
    query: &Query,
    nsec_type: &str,
    msg: impl Display,
) -> Proof {
    debug!(
        "{nsec_type} proof for {name}, returning {proof}: {msg}",
        name = query.name()
    );
    proof
}

/// Maximum cache lifetime for an RRset with BOGUS validation.
///
/// RFC 4035 §4.7 requires implementations to assign a small TTL since the wire TTL
/// is attacker-influenced and RFC 9520 §3.2 caps cached resolution failures at 300s.
pub const BOGUS_CACHE_TTL: Duration = Duration::from_secs(60);

/// The maximum number of key tag collisions to accept when:
///
/// 1) Retrieving DNSKEY records for a zone
/// 2) Retrieving DS records from a parent zone
///
/// Any colliding records encountered beyond this limit will be discarded.
const MAX_KEY_TAG_COLLISIONS: usize = 2;

/// The maximum number of RRSIGs to attempt to validate for each RRSET.
const MAX_RRSIGS_PER_RRSET: usize = 8;

/// The default validation cache size.  This is somewhat arbitrary, but set to the same size as the default
/// recursor response cache
const DEFAULT_VALIDATION_CACHE_SIZE: usize = 1_048_576;

#[cfg(test)]
mod test {
    use super::ValidationPolicy;
    use std::{
        net::Ipv4Addr,
        time::{Duration, Instant},
    };

    use super::{find_nsec_covering_record, no_closer_matches, verify_nsec, RrsigValidity};
    use crate::{
        dnssec::{
            DnsRequestOptions, Proof, ProofError, ProofErrorKind, RrsetVerificationContext,
            ValidationCache,
        },
        proto::{
            dnssec::{
                rdata::{
                    DNSSECRData, SigInput, DNSKEY as rdataDNSKEY, NSEC as rdataNSEC,
                    RRSIG as rdataRRSIG,
                },
                Algorithm, PublicKeyBuf,
            },
            op::{Query, ResponseCode},
            rr::{
                rdata, Name, RData, Record, RecordSet,
                RecordType::{A, AAAA, DNSKEY, DS, MX, NS, NSEC, RRSIG, SOA, TXT},
                SerialNumber,
            },
            ProtoError,
        },
    };

    #[test]
    fn validation_cache_snapshot_reports_busy_lock_as_unavailable() {
        let cache = ValidationCache::new(4);
        let empty = cache.snapshot();
        assert_eq!(empty.entries, Some(0));
        assert_eq!(empty.capacity, 4);

        let _held = cache.inner.lock();
        let busy = cache.snapshot();
        assert_eq!(busy.entries, None);
        assert_eq!(busy.capacity, 4);
    }

    use test_support::subscribe;

    #[test]
    fn alias_denial_uses_only_a_complete_unambiguous_chain_with_known_proofs() {
        use crate::proto::op::{DnsResponse, Message, OpCode};
        let name = |s: &str| Name::from_ascii(s).unwrap();
        let start = name("alias.test.");
        let middle = name("next.test.");
        let end = name("absent.test.");
        let query = Query::query(start.clone(), A);
        let cname = |owner: &Name, target: &Name| {
            let mut r = Record::from_rdata(
                owner.clone(),
                60,
                RData::CNAME(rdata::CNAME(target.clone())),
            );
            r.proof = Proof::Secure;
            r
        };
        let zone = name("test.");
        let mut soa = Record::from_rdata(
            zone.clone(),
            60,
            RData::SOA(rdata::SOA::new(
                zone.clone(),
                zone.clone(),
                1,
                60,
                60,
                600,
                60,
            )),
        );
        soa.proof = Proof::Secure;
        let target = |answers: Vec<Record>, question: &Query, soa: &Record| {
            let mut message = Message::response(1, OpCode::Query);
            message.metadata.response_code = ResponseCode::NXDomain;
            message.add_query(question.clone());
            message.add_answers(answers);
            message.add_authority(soa.clone());
            super::negative_alias_target(question, &DnsResponse::from_message(message).unwrap())
        };
        let first = cname(&start, &middle);
        let last = cname(&middle, &end);
        assert_eq!(
            target(vec![last.clone(), first.clone()], &query, &soa),
            Some(Query::query(end.clone(), A))
        );
        for chain in [
            vec![first.clone(), first.clone()],
            vec![first.clone(), cname(&middle, &start)],
            vec![first.clone(), cname(&end, &middle)],
            vec![first.clone(), cname(&start, &end)],
        ] {
            assert!(target(chain, &query, &soa).is_none());
        }
        let mut insecure = last;
        insecure.proof = Proof::Insecure;
        assert_eq!(
            target(vec![first.clone(), insecure.clone()], &query, &soa),
            Some(Query::query(end, A))
        );
        for proof in [Proof::Indeterminate, Proof::Bogus] {
            let mut unverified = insecure.clone();
            unverified.proof = proof;
            assert!(target(vec![first.clone(), unverified], &query, &soa).is_none());
        }
        assert!(target(vec![first.clone()], &Query::query(start.clone(), DS), &soa).is_none());
        soa.proof = Proof::Insecure;
        assert!(target(vec![first], &query, &soa).is_none());
    }

    #[test]
    fn test_no_closer_matches() -> Result<(), ProtoError> {
        subscribe();

        assert!(no_closer_matches(
            &Name::from_ascii("a.a.a.z.w.example")?,
            Some(&Name::from_ascii("example.")?),
            &[
                // This NSEC encloses the query name and proves that no closer wildcard match
                // exists in the zone.
                (
                    &Name::from_ascii("x.y.w.example.")?,
                    &rdataNSEC::new(Name::from_ascii("xx.example.")?, [MX, NSEC, RRSIG],),
                ),
            ],
            Some(&Name::from_ascii("*.w.example.")?),
        ),);

        assert!(!no_closer_matches(
            &Name::from_ascii("a.a.a.z.w.example")?,
            Some(&Name::from_ascii("example.")?),
            &[
                // This doesn't prove the non-existence of the closer wildcard
                (
                    &Name::from_ascii("*.w.example.")?,
                    &rdataNSEC::new(Name::from_ascii("z.w.example.")?, [MX, NSEC, RRSIG],),
                ),
            ],
            Some(&Name::from_ascii("*.w.example.")?),
        ),);

        assert!(!no_closer_matches(
            &Name::from_ascii("a.a.a.z.w.example")?,
            Some(&Name::from_ascii("example.")?),
            &[(
                &Name::from_ascii("x.y.w.example.")?,
                &rdataNSEC::new(Name::from_ascii("xx.example.")?, [MX, NSEC, RRSIG],),
            ),],
            // no_closer_matches requires a wildcard base name be present
            None,
        ),);

        // SOA mismatch
        assert!(!no_closer_matches(
            &Name::from_ascii("a.a.a.z.w.example")?,
            Some(&Name::from_ascii("z.example.")?),
            &[
                // This NSEC encloses the query name and proves that no closer wildcard match
                // exists in the zone.
                (
                    &Name::from_ascii("x.y.w.example.")?,
                    &rdataNSEC::new(Name::from_ascii("xx.example.")?, [MX, NSEC, RRSIG],),
                ),
                // This NSEC proves the requested record type does not exist at the wildcard
                (
                    &Name::from_ascii("*.w.example.")?,
                    &rdataNSEC::new(Name::from_ascii("xw.example.")?, [MX, NSEC, RRSIG],),
                ),
            ],
            Some(&Name::from_ascii("*.w.example.")?),
        ),);

        // Irrelevant wildcard.
        assert!(!no_closer_matches(
            &Name::from_ascii("a.a.a.z.w.example")?,
            Some(&Name::from_ascii("example.")?),
            &[
                // This NSEC encloses the query name and proves that no closer wildcard match
                // exists in the zone.
                (
                    &Name::from_ascii("x.y.w.example.")?,
                    &rdataNSEC::new(Name::from_ascii("xx.example.")?, [MX, NSEC, RRSIG],),
                ),
                // This NSEC proves the requested record type does not exist at the wildcard
                (
                    &Name::from_ascii("*.x.example.")?,
                    &rdataNSEC::new(Name::from_ascii("xw.example.")?, [MX, NSEC, RRSIG],),
                ),
            ],
            Some(&Name::from_ascii("*.x.example.")?),
        ),);

        Ok(())
    }

    // These test cases prove a name does not exist
    #[test]
    fn nsec_name_error() -> Result<(), ProtoError> {
        subscribe();

        // Based on RFC 4035 B.2 - Name Error
        assert_eq!(
            verify_nsec(
                &Query::query(Name::from_ascii("ml.example.")?, A),
                Some(&Name::from_ascii("example.")?),
                ResponseCode::NXDomain,
                &[],
                &[
                    // This NSEC encloses the query name and proves the record does not exist.
                    (
                        &Name::from_ascii("b.example.")?,
                        &rdataNSEC::new(Name::from_ascii("ns1.example.")?, [NS, RRSIG, NSEC],),
                    ),
                    // This NSEC proves no covering wildcard record exists (i.e., it encloses
                    // *.example. and thus proves that record does not exist.)
                    (
                        &Name::from_ascii("example.")?,
                        &rdataNSEC::new(
                            Name::from_ascii("a.example.")?,
                            [DNSKEY, MX, NS, NSEC, RRSIG, SOA],
                        ),
                    )
                ],
            ),
            Proof::Secure
        );

        // Single NSEC that proves the record does not exist, and no covering wildcard exists.
        assert_eq!(
            verify_nsec(
                &Query::query(Name::from_ascii("a.example.")?, A),
                Some(&Name::from_ascii("example.")?),
                ResponseCode::NXDomain,
                &[],
                &[(
                    &Name::from_ascii("example.")?,
                    &rdataNSEC::new(Name::from_ascii("c.example.")?, [SOA, NS, RRSIG, NSEC],),
                ),],
            ),
            Proof::Secure
        );

        Ok(())
    }

    /// Ensure invalid name error NSEC scenarios fail
    #[test]
    fn nsec_invalid_name_error() -> Result<(), ProtoError> {
        subscribe();
        assert_eq!(
            verify_nsec(
                &Query::query(Name::from_ascii("ml.example.")?, A),
                Some(&Name::from_ascii("example.")?),
                ResponseCode::NXDomain,
                &[],
                &[
                    // This NSEC does not enclose the query name and so should cause this
                    // verification to fail
                    (
                        &Name::from_ascii("ml.example.")?,
                        &rdataNSEC::new(Name::from_ascii("ns1.example.")?, [NS, RRSIG, NSEC],),
                    ),
                    // This NSEC proves no covering wildcard record exists (i.e., it encloses
                    // *.example. and thus proves that record does not exist.)
                    (
                        &Name::from_ascii("example.")?,
                        &rdataNSEC::new(
                            Name::from_ascii("a.example.")?,
                            [DNSKEY, MX, NS, NSEC, RRSIG, SOA],
                        ),
                    )
                ],
            ),
            Proof::Bogus
        );

        // Test without proving wildcard non-existence.
        assert_eq!(
            verify_nsec(
                &Query::query(Name::from_ascii("ml.example.")?, A),
                Some(&Name::from_ascii("example.")?),
                ResponseCode::NXDomain,
                &[],
                &[
                    // This NSEC encloses the query name and proves the record does not exist.
                    (
                        &Name::from_ascii("ml.example.")?,
                        &rdataNSEC::new(Name::from_ascii("ns1.example.")?, [NS, RRSIG, NSEC],),
                    ),
                ],
            ),
            Proof::Bogus
        );

        // Invalid SOA
        assert_eq!(
            verify_nsec(
                &Query::query(Name::from_ascii("ml.example.")?, A),
                Some(&Name::from_ascii("example2.")?),
                ResponseCode::NXDomain,
                &[],
                &[
                    // This NSEC encloses the query name and proves the record does not exist.
                    (
                        &Name::from_ascii("b.example.")?,
                        &rdataNSEC::new(Name::from_ascii("ns1.example.")?, [NS, RRSIG, NSEC],),
                    ),
                    // This NSEC proves no covering wildcard record exists (i.e., it encloses
                    // *.example. and thus proves that record does not exist.)
                    (
                        &Name::from_ascii("example.")?,
                        &rdataNSEC::new(
                            Name::from_ascii("a.example.")?,
                            [DNSKEY, MX, NS, NSEC, RRSIG, SOA],
                        ),
                    )
                ],
            ),
            Proof::Bogus
        );

        Ok(())
    }

    // RFC 6840 §4.1: an ancestor-delegation NSEC at a zone cut (parent-side, with NS set
    // and SOA clear) MUST NOT be used to prove nonexistence of any name strictly below
    // that cut. The signer is the parent and the only authenticated denial it can carry is
    // for DS at the cut owner itself.
    #[test]
    fn nsec_invalid_ancestor_delegation_nxdomain() -> Result<(), ProtoError> {
        subscribe();

        assert_eq!(
            verify_nsec(
                &Query::query(Name::from_ascii("www.deleg.")?, A),
                Some(&Name::root()),
                ResponseCode::NXDomain,
                &[],
                &[
                    // Parent-side ancestor-delegation NSEC at the zone cut.
                    (
                        &Name::from_ascii("deleg.")?,
                        &rdataNSEC::new(Name::from_ascii("honest.")?, [NS, DS, RRSIG, NSEC],),
                    ),
                    // Root NSEC covering `*.` (the slot where a wildcard at the
                    // root would live), used here to attempt to prove that no
                    // wildcard at the parent could synthesize the answer.
                    (
                        &Name::root(),
                        &rdataNSEC::new(
                            Name::from_ascii("deleg.")?,
                            [NS, SOA, RRSIG, NSEC, DNSKEY],
                        ),
                    ),
                ],
            ),
            Proof::Bogus
        );

        // NODATA at the cut owner itself: the same parent-side NSEC must not
        // authenticate the absence of any type other than DS at `deleg.`.
        assert_eq!(
            verify_nsec(
                &Query::query(Name::from_ascii("deleg.")?, A),
                Some(&Name::root()),
                ResponseCode::NoError,
                &[],
                &[(
                    &Name::from_ascii("deleg.")?,
                    &rdataNSEC::new(Name::from_ascii("honest.")?, [NS, DS, RRSIG, NSEC],),
                )],
            ),
            Proof::Bogus
        );

        // RFC 6840 §4.1 exception: the parent-side NSEC at the cut DOES
        // authenticate the absence of DS at the cut owner. This is the only
        // legitimate use of this NSEC and must continue to validate.
        assert_eq!(
            verify_nsec(
                &Query::query(Name::from_ascii("insecure-deleg.")?, DS),
                Some(&Name::root()),
                ResponseCode::NoError,
                &[],
                &[(
                    &Name::from_ascii("insecure-deleg.")?,
                    &rdataNSEC::new(Name::from_ascii("next.")?, [NS, RRSIG, NSEC],),
                )],
            ),
            Proof::Secure
        );

        Ok(())
    }

    // RFC 4035 §3.1.3.2 / §5.4 / RFC 8020 §3.1: an NSEC whose Next Domain
    // Name is a strict descendant of the query name proves that the query
    // name exists as an empty non-terminal (ENT). Such an NSEC must not
    // authenticate NXDOMAIN at the query name. The correct rcode is
    // NOERROR/NODATA.
    #[test]
    fn nsec_invalid_empty_non_terminal_nxdomain() -> Result<(), ProtoError> {
        subscribe();

        // Single-label ENT covered by the apex NSEC.
        assert_eq!(
            verify_nsec(
                &Query::query(Name::from_ascii("b.poc.")?, TXT),
                Some(&Name::from_ascii("poc.")?),
                ResponseCode::NXDomain,
                &[],
                &[(
                    &Name::from_ascii("poc.")?,
                    &rdataNSEC::new(
                        Name::from_ascii("a.b.poc.")?,
                        [NS, SOA, TXT, RRSIG, NSEC, DNSKEY],
                    ),
                )],
            ),
            Proof::Bogus
        );

        // Deeper ENT covered by a mid-zone NSEC.
        assert_eq!(
            verify_nsec(
                &Query::query(Name::from_ascii("y.z.poc.")?, TXT),
                Some(&Name::from_ascii("poc.")?),
                ResponseCode::NXDomain,
                &[],
                &[(
                    &Name::from_ascii("z.poc.")?,
                    &rdataNSEC::new(Name::from_ascii("x.y.z.poc.")?, [TXT, RRSIG, NSEC],),
                )],
            ),
            Proof::Bogus
        );

        // Single-label ENT covered by a non-apex NSEC.
        assert_eq!(
            verify_nsec(
                &Query::query(Name::from_ascii("b.poc.")?, TXT),
                Some(&Name::from_ascii("poc.")?),
                ResponseCode::NXDomain,
                &[],
                &[(
                    &Name::from_ascii("a.poc.")?,
                    &rdataNSEC::new(Name::from_ascii("c.b.poc.")?, [TXT, RRSIG, NSEC],),
                )],
            ),
            Proof::Bogus
        );

        // Same proof shape with rcode=NoError is the legitimate ENT NODATA
        // response per RFC 8020 §3.1 and must validate.
        assert_eq!(
            verify_nsec(
                &Query::query(Name::from_ascii("b.poc.")?, TXT),
                Some(&Name::from_ascii("poc.")?),
                ResponseCode::NoError,
                &[],
                &[(
                    &Name::from_ascii("poc.")?,
                    &rdataNSEC::new(
                        Name::from_ascii("a.b.poc.")?,
                        [NS, SOA, TXT, RRSIG, NSEC, DNSKEY],
                    ),
                )],
            ),
            Proof::Secure
        );

        // Deeper ENT NODATA companion.
        assert_eq!(
            verify_nsec(
                &Query::query(Name::from_ascii("y.z.poc.")?, TXT),
                Some(&Name::from_ascii("poc.")?),
                ResponseCode::NoError,
                &[],
                &[(
                    &Name::from_ascii("z.poc.")?,
                    &rdataNSEC::new(Name::from_ascii("x.y.z.poc.")?, [TXT, RRSIG, NSEC],),
                )],
            ),
            Proof::Secure
        );

        // True NXDOMAIN with a sibling next-domain must remain Secure.
        assert_eq!(
            verify_nsec(
                &Query::query(Name::from_ascii("b.poc.")?, TXT),
                Some(&Name::from_ascii("poc.")?),
                ResponseCode::NXDomain,
                &[],
                &[
                    (
                        &Name::from_ascii("a.poc.")?,
                        &rdataNSEC::new(Name::from_ascii("c.poc.")?, [TXT, RRSIG, NSEC],),
                    ),
                    // Apex NSEC covering `*.poc.` to rule out a wildcard.
                    (
                        &Name::from_ascii("poc.")?,
                        &rdataNSEC::new(
                            Name::from_ascii("a.poc.")?,
                            [NS, SOA, RRSIG, NSEC, DNSKEY],
                        ),
                    ),
                ],
            ),
            Proof::Secure
        );

        // Ancestor-delegation NSEC (NS set, SOA clear) at `a.poc.` marks an
        // insecure delegation at a sibling of the ENT. Its signer is the
        // parent zone `poc.`, and a next-domain of `c.b.poc.` proves that
        // `b.poc.` exists as an ENT in `poc.`. RFC 6840 §4.1 only forbids
        // using this NSEC to deny names below the cut at `a.poc.`; using it
        // to prove ENT existence at the sibling `b.poc.` is legitimate.
        assert_eq!(
            verify_nsec(
                &Query::query(Name::from_ascii("b.poc.")?, TXT),
                Some(&Name::from_ascii("poc.")?),
                ResponseCode::NoError,
                &[],
                &[(
                    &Name::from_ascii("a.poc.")?,
                    &rdataNSEC::new(Name::from_ascii("c.b.poc.")?, [NS, RRSIG, NSEC],),
                )],
            ),
            Proof::Secure
        );

        // Same shape under NXDOMAIN: the rcode contradicts the proof that
        // `b.poc.` exists, so the validator must reject as Bogus regardless
        // of the covering NSEC's ancestor-delegation flag.
        assert_eq!(
            verify_nsec(
                &Query::query(Name::from_ascii("b.poc.")?, TXT),
                Some(&Name::from_ascii("poc.")?),
                ResponseCode::NXDomain,
                &[],
                &[(
                    &Name::from_ascii("a.poc.")?,
                    &rdataNSEC::new(Name::from_ascii("c.b.poc.")?, [NS, RRSIG, NSEC],),
                )],
            ),
            Proof::Bogus
        );

        // A NoError response with answer records must not short-circuit to
        // Secure based on an ENT-shaped NSEC alone. Wildcard expansion
        // requires the full closest-encloser proof.
        let input = SigInput {
            type_covered: TXT,
            algorithm: Algorithm::ED25519,
            num_labels: 2,
            original_ttl: 3600,
            sig_expiration: SerialNumber::new(0),
            sig_inception: SerialNumber::new(0),
            key_tag: 0,
            signer_name: Name::root(),
        };
        let rrsig = rdataRRSIG::from_sig(input, vec![]);
        let mut rrsig_record = Record::from_rdata(
            Name::from_ascii("b.poc.")?,
            3600,
            RData::DNSSEC(DNSSECRData::RRSIG(rrsig)),
        );
        rrsig_record.proof = Proof::Secure;
        let answers = [
            Record::from_rdata(
                Name::from_ascii("b.poc.")?,
                3600,
                RData::TXT(rdata::TXT::try_from("forged".to_string()).unwrap()),
            ),
            rrsig_record,
        ];
        assert_eq!(
            verify_nsec(
                &Query::query(Name::from_ascii("b.poc.")?, TXT),
                Some(&Name::from_ascii("poc.")?),
                ResponseCode::NoError,
                &answers,
                &[(
                    &Name::from_ascii("poc.")?,
                    &rdataNSEC::new(
                        Name::from_ascii("a.b.poc.")?,
                        [NS, SOA, TXT, RRSIG, NSEC, DNSKEY],
                    ),
                )],
            ),
            Proof::Bogus
        );

        // Wrap-around NSEC where next-domain is the SOA owner. The SOA is
        // an ancestor of every name in the zone, so this case must be
        // excluded from the ENT check.
        assert_eq!(
            verify_nsec(
                &Query::query(Name::from_ascii("zzz.poc.")?, TXT),
                Some(&Name::from_ascii("poc.")?),
                ResponseCode::NXDomain,
                &[],
                &[
                    (
                        &Name::from_ascii("last.poc.")?,
                        &rdataNSEC::new(Name::from_ascii("poc.")?, [TXT, RRSIG, NSEC],),
                    ),
                    // Apex NSEC covering `*.poc.` to rule out a wildcard.
                    (
                        &Name::from_ascii("poc.")?,
                        &rdataNSEC::new(
                            Name::from_ascii("a.poc.")?,
                            [NS, SOA, RRSIG, NSEC, DNSKEY],
                        ),
                    ),
                ],
            ),
            Proof::Secure
        );

        Ok(())
    }

    // These test cases prove that the requested record type does not exist at the query name
    #[test]
    fn nsec_no_data_error() -> Result<(), ProtoError> {
        subscribe();

        // Based on RFC 4035 B.3 - No Data Error
        assert_eq!(
            verify_nsec(
                &Query::query(Name::from_ascii("ns1.example.")?, MX),
                Some(&Name::from_ascii("example.")?),
                ResponseCode::NoError,
                &[],
                &[
                    // This NSEC encloses the query name and proves the record does exist, but
                    // the requested record type does not.
                    (
                        &Name::from_ascii("ns1.example.")?,
                        &rdataNSEC::new(Name::from_ascii("ns2.example.")?, [A, NSEC, RRSIG],),
                    ),
                ],
            ),
            Proof::Secure
        );

        // Record type at the SOA does not exist.
        assert_eq!(
            verify_nsec(
                &Query::query(Name::from_ascii("example.")?, MX),
                Some(&Name::from_ascii("example.")?),
                ResponseCode::NoError,
                &[],
                &[
                    // This NSEC encloses the query name and proves the record does exist, but
                    // the requested record type does not.
                    (
                        &Name::from_ascii("example.")?,
                        &rdataNSEC::new(Name::from_ascii("a.example.")?, [A, NSEC, RRSIG, SOA],),
                    ),
                ],
            ),
            Proof::Secure
        );

        Ok(())
    }

    // Ensure invalid no data NSEC scenarios fails
    #[test]
    fn nsec_invalid_no_data_error() -> Result<(), ProtoError> {
        subscribe();

        assert_eq!(
            verify_nsec(
                &Query::query(Name::from_ascii("ns1.example.")?, MX),
                Some(&Name::from_ascii("example.")?),
                ResponseCode::NoError,
                &[],
                &[
                    // This NSEC claims the requested record type DOES exist at ns1.example.
                    (
                        &Name::from_ascii("ns1.example.")?,
                        &rdataNSEC::new(Name::from_ascii("ns2.example.")?, [A, NSEC, RRSIG, MX],),
                    ),
                ],
            ),
            Proof::Bogus
        );

        assert_eq!(
            verify_nsec(
                &Query::query(Name::from_ascii("ns1.example.")?, MX),
                Some(&Name::from_ascii("example.")?),
                ResponseCode::NoError,
                &[],
                &[
                    // In this case, the response indicates *some* record exists at ns1.example., just not an
                    // MX record. This NSEC claims ns1.example. does not exist at all.
                    (
                        &Name::from_ascii("ml.example.")?,
                        &rdataNSEC::new(Name::from_ascii("ns2.example.")?, [A, NSEC, RRSIG],),
                    ),
                ],
            ),
            Proof::Bogus
        );

        assert_eq!(
            verify_nsec(
                &Query::query(Name::from_ascii("ns1.example.")?, MX),
                Some(&Name::from_ascii("example.")?),
                ResponseCode::NoError,
                &[],
                &[
                    // This NSEC claims nothing exists from the SOA to ns2.example.
                    (
                        &Name::from_ascii("example.")?,
                        &rdataNSEC::new(Name::from_ascii("ns2.example.")?, [A, NSEC, RRSIG],),
                    ),
                ],
            ),
            Proof::Bogus
        );

        Ok(())
    }

    // Ensure that positive answers expanded from wildcards pass validation
    #[test]
    fn nsec_wildcard_expansion() -> Result<(), ProtoError> {
        subscribe();

        let input = SigInput {
            type_covered: MX,
            algorithm: Algorithm::ED25519,
            num_labels: 2,
            original_ttl: 3600,
            sig_expiration: SerialNumber::new(0),
            sig_inception: SerialNumber::new(0),
            key_tag: 0,
            signer_name: Name::root(),
        };

        let rrsig = rdataRRSIG::from_sig(input, vec![]);
        let mut rrsig_record = Record::from_rdata(
            Name::from_ascii("a.z.w.example.")?,
            3600,
            RData::DNSSEC(DNSSECRData::RRSIG(rrsig)),
        );
        rrsig_record.proof = Proof::Secure;

        let answers = [
            Record::from_rdata(
                Name::from_ascii("a.z.w.example.")?,
                3600,
                RData::MX(rdata::MX::new(10, Name::from_ascii("a.z.w.example.")?)),
            ),
            rrsig_record,
        ];

        // Based on RFC 4035 B.6 - Wildcard Expansion
        assert_eq!(
            verify_nsec(
                &Query::query(Name::from_ascii("a.z.w.example.")?, MX),
                None,
                ResponseCode::NoError,
                &answers,
                &[
                    // This NSEC encloses the query name and proves that no closer wildcard match
                    // exists in the zone.
                    (
                        &Name::from_ascii("x.y.w.example.")?,
                        &rdataNSEC::new(Name::from_ascii("xx.example.")?, [MX, NSEC, RRSIG],),
                    ),
                ],
            ),
            Proof::Secure
        );

        // This response could not have been synthesized from the query name (z.example can't be expanded from *.w.example
        assert_eq!(
            verify_nsec(
                &Query::query(Name::from_ascii("z.example.")?, MX),
                Some(&Name::from_ascii("example.")?),
                ResponseCode::NoError,
                &answers,
                &[
                    // This NSEC encloses the query name and proves that z.example. does not exist.
                    (
                        &Name::from_ascii("y.example.")?,
                        &rdataNSEC::new(Name::from_ascii("example.")?, [A, NSEC, RRSIG],),
                    ),
                    // This NSEC proves *.example. exists and contains an MX record.
                    (
                        &Name::from_ascii("example.")?,
                        &rdataNSEC::new(
                            Name::from_ascii("a.example.")?,
                            [MX, NS, NSEC, RRSIG, SOA],
                        ),
                    ),
                ],
            ),
            Proof::Bogus
        );

        Ok(())
    }

    // Ensure that defective wildcard expansion positive answer scenarios fail validation
    #[test]
    fn nsec_invalid_wildcard_expansion() -> Result<(), ProtoError> {
        subscribe();

        let input = SigInput {
            type_covered: MX,
            algorithm: Algorithm::ED25519,
            num_labels: 2,
            original_ttl: 0,
            sig_expiration: SerialNumber::new(0),
            sig_inception: SerialNumber::new(0),
            key_tag: 0,
            signer_name: Name::root(),
        };

        let rrsig = rdataRRSIG::from_sig(input, vec![]);
        let mut rrsig_record = Record::from_rdata(
            Name::from_ascii("a.z.w.example.")?,
            3600,
            RData::DNSSEC(DNSSECRData::RRSIG(rrsig)),
        );
        rrsig_record.proof = Proof::Secure;

        let answers = [
            Record::from_rdata(
                Name::from_ascii("a.z.w.example.")?,
                3600,
                RData::MX(rdata::MX::new(10, Name::from_ascii("a.z.w.example.")?)),
            ),
            rrsig_record,
        ];

        assert_eq!(
            verify_nsec(
                &Query::query(Name::from_ascii("a.z.w.example.")?, MX),
                None,
                ResponseCode::NoError,
                &answers,
                &[
                    // This NSEC does not prove the non-existence of *.z.w.example.
                    (
                        &Name::from_ascii("x.y.w.example.")?,
                        &rdataNSEC::new(Name::from_ascii("z.w.example.")?, [MX, NSEC, RRSIG],),
                    ),
                ],
            ),
            Proof::Bogus
        );

        assert_eq!(
            verify_nsec(
                &Query::query(Name::from_ascii("a.z.w.example.")?, MX),
                None,
                ResponseCode::NoError,
                &answers,
                &[],
            ),
            Proof::Bogus
        );

        Ok(())
    }

    #[test]
    fn nsec_wildcard_no_data_error() -> Result<(), ProtoError> {
        subscribe();

        // Based on RFC 4035 B.7 - Wildcard No Data Error
        assert_eq!(
            verify_nsec(
                &Query::query(Name::from_ascii("a.z.w.example.")?, AAAA),
                Some(&Name::from_ascii("example.")?),
                ResponseCode::NoError,
                &[],
                &[
                    // This NSEC encloses the query name and proves that no closer wildcard match
                    // exists in the zone.
                    (
                        &Name::from_ascii("x.y.w.example.")?,
                        &rdataNSEC::new(Name::from_ascii("xx.example.")?, [MX, NSEC, RRSIG],),
                    ),
                    // This NSEC proves the requested record type does not exist at the wildcard
                    (
                        &Name::from_ascii("*.w.example.")?,
                        &rdataNSEC::new(Name::from_ascii("xw.example.")?, [MX, NSEC, RRSIG],),
                    ),
                ],
            ),
            Proof::Secure
        );

        assert_eq!(
            verify_nsec(
                &Query::query(Name::from_ascii("zzzzzz.hickory-dns.testing.")?, TXT),
                Some(&Name::from_ascii("hickory-dns.testing.")?),
                ResponseCode::NoError,
                &[],
                &[
                    // This NSEC proves zzzzzz.hickory-dns.testing. does not exist.
                    (
                        &Name::from_ascii("record.hickory-dns.testing.")?,
                        &rdataNSEC::new(
                            Name::from_ascii("hickory-dns.testing.")?,
                            [A, NSEC, RRSIG],
                        ),
                    ),
                    // This NSEC proves a wildcard does exist at *.hickory-dns.testing. but does not contain the
                    // requested record type.
                    (
                        &Name::from_ascii("*.hickory-dns.testing.")?,
                        &rdataNSEC::new(
                            Name::from_ascii("primary0.hickory-dns.testing.")?,
                            [A, NSEC, RRSIG],
                        ),
                    ),
                ],
            ),
            Proof::Secure
        );

        Ok(())
    }

    #[test]
    fn nsec_invalid_wildcard_no_data_error() -> Result<(), ProtoError> {
        subscribe();

        assert_eq!(
            verify_nsec(
                &Query::query(Name::from_ascii("a.z.w.example.")?, AAAA),
                Some(&Name::from_ascii("example.")?),
                ResponseCode::NoError,
                &[],
                &[
                    // This NSEC doesn't prove the non-existence of the query name
                    (
                        &Name::from_ascii("x.y.w.example.")?,
                        &rdataNSEC::new(Name::from_ascii("z.w.example.")?, [MX, NSEC, RRSIG],),
                    ),
                    // This NSEC proves the wildcard does not contain the requested record type
                    (
                        &Name::from_ascii("*.w.example.")?,
                        &rdataNSEC::new(Name::from_ascii("x.y.w.example.")?, [MX, NSEC, RRSIG],),
                    ),
                ],
            ),
            Proof::Bogus
        );

        assert_eq!(
            verify_nsec(
                &Query::query(Name::from_ascii("a.z.w.example.")?, AAAA),
                Some(&Name::from_ascii("example.")?),
                ResponseCode::NoError,
                &[],
                &[
                    // This NSEC proves the query name does not exist
                    (
                        &Name::from_ascii("x.y.w.example.")?,
                        &rdataNSEC::new(Name::from_ascii("xx.example.")?, [MX, NSEC, RRSIG],),
                    ),
                    // This NSEC proves the requested record type exists at the wildcard
                    (
                        &Name::from_ascii("*.w.example.")?,
                        &rdataNSEC::new(Name::from_ascii("xw.example.")?, [AAAA, MX, NSEC, RRSIG],),
                    ),
                ],
            ),
            Proof::Bogus
        );

        assert_eq!(
            verify_nsec(
                &Query::query(Name::from_ascii("r.hickory-dns.testing.")?, TXT),
                Some(&Name::from_ascii("hickory-dns.testing.")?),
                ResponseCode::NoError,
                &[],
                &[
                    // There is no NSEC proving the non-existence of r.hickory-dns.testing.

                    // This NSEC proves a wildcard does exist at *.hickory-dns.testing. but does not contain the
                    // requested record type.
                    (
                        &Name::from_ascii("*.hickory-dns.testing.")?,
                        &rdataNSEC::new(
                            Name::from_ascii("primary0.hickory-dns.testing.")?,
                            [A, NSEC, RRSIG],
                        ),
                    ),
                ],
            ),
            Proof::Bogus
        );

        Ok(())
    }

    #[test]
    fn rrsig_off_tree_signer_rejected() {
        subscribe();
        let (rrset, rrsig_rec, dnskey_rec) =
            make_rrsig_check_inputs("www.victim.hack.", "evil.hack.");
        let rrsig_ref = rrsig_rec.try_borrow::<rdataRRSIG>().unwrap();
        let dnskey_ref = dnskey_rec.try_borrow::<rdataDNSKEY>().unwrap();
        assert!(matches!(
            RrsigValidity::check(rrsig_ref, &rrset, dnskey_ref, 1000),
            RrsigValidity::WrongRrsig
        ));
    }

    #[test]
    fn rrsig_zone_signer_accepted() {
        subscribe();
        let (rrset, rrsig_rec, dnskey_rec) =
            make_rrsig_check_inputs("www.victim.hack.", "victim.hack.");
        let rrsig_ref = rrsig_rec.try_borrow::<rdataRRSIG>().unwrap();
        let dnskey_ref = dnskey_rec.try_borrow::<rdataDNSKEY>().unwrap();
        assert!(matches!(
            RrsigValidity::check(rrsig_ref, &rrset, dnskey_ref, 1000),
            RrsigValidity::ValidRrsig
        ));
    }

    #[test]
    fn rrsig_apex_self_signed_accepted() {
        subscribe();
        let (rrset, rrsig_rec, dnskey_rec) =
            make_rrsig_check_inputs("victim.hack.", "victim.hack.");
        let rrsig_ref = rrsig_rec.try_borrow::<rdataRRSIG>().unwrap();
        let dnskey_ref = dnskey_rec.try_borrow::<rdataDNSKEY>().unwrap();
        assert!(matches!(
            RrsigValidity::check(rrsig_ref, &rrset, dnskey_ref, 1000),
            RrsigValidity::ValidRrsig
        ));
    }

    #[test]
    fn rrsig_parent_signer_accepted() {
        subscribe();
        let (rrset, rrsig_rec, dnskey_rec) = make_rrsig_check_inputs("victim.hack.", "hack.");
        let rrsig_ref = rrsig_rec.try_borrow::<rdataRRSIG>().unwrap();
        let dnskey_ref = dnskey_rec.try_borrow::<rdataDNSKEY>().unwrap();
        assert!(matches!(
            RrsigValidity::check(rrsig_ref, &rrset, dnskey_ref, 1000),
            RrsigValidity::ValidRrsig
        ));
    }

    #[test]
    fn rrsig_child_cannot_sign_parent() {
        subscribe();
        let (rrset, rrsig_rec, dnskey_rec) = make_rrsig_check_inputs("hack.", "victim.hack.");
        let rrsig_ref = rrsig_rec.try_borrow::<rdataRRSIG>().unwrap();
        let dnskey_ref = dnskey_rec.try_borrow::<rdataDNSKEY>().unwrap();
        assert!(matches!(
            RrsigValidity::check(rrsig_ref, &rrset, dnskey_ref, 1000),
            RrsigValidity::WrongRrsig
        ));
    }

    /// Build a matching (rrset, rrsig_record, dnskey_record) triplet for testing
    /// `RrsigValidity::check()`. The RRSIG and DNSKEY have consistent key tags,
    /// algorithms, and time windows so that only the signer-name/zone relationship
    /// determines the outcome.
    fn make_rrsig_check_inputs(rrset_name: &str, signer_name: &str) -> (RecordSet, Record, Record) {
        let rrset_name = Name::from_ascii(rrset_name).unwrap();
        let signer_name = Name::from_ascii(signer_name).unwrap();

        let dnskey = rdataDNSKEY::new(
            true,  // zone_key
            true,  // secure_entry_point
            false, // revoke
            PublicKeyBuf::new(vec![0u8; 32], Algorithm::ED25519),
        );
        let key_tag = dnskey.calculate_key_tag().unwrap();

        let sig_input = SigInput {
            type_covered: A,
            algorithm: Algorithm::ED25519,
            num_labels: rrset_name.num_labels(),
            original_ttl: 300,
            sig_expiration: SerialNumber::new(1_000_000),
            sig_inception: SerialNumber::new(0),
            key_tag,
            signer_name: signer_name.clone(),
        };
        let rrsig = rdataRRSIG::from_sig(sig_input, vec![0u8; 64]);

        let rrset = RecordSet::new(rrset_name.clone(), A, 0);
        let rrsig_record =
            Record::from_rdata(rrset_name, 300, RData::DNSSEC(DNSSECRData::RRSIG(rrsig)));
        let dnskey_record =
            Record::from_rdata(signer_name, 300, RData::DNSSEC(DNSSECRData::DNSKEY(dnskey)));

        (rrset, rrsig_record, dnskey_record)
    }

    #[test]
    fn validation_cache_clamps_bogus_ttl() {
        // RFC 4035 §4.7:
        //   Since RRsets that fail to validate do not have trustworthy TTLs,
        //   the implementation MUST assign a TTL.  This TTL SHOULD be small,
        //   in order to mitigate the effect of caching the results of an
        //   attack.

        let name = Name::from_ascii("bogus.example.").unwrap();
        let query = Query::query(name.clone(), A);

        let mut rrset = RecordSet::new(name.clone(), A, 0);
        let record = Record::from_rdata(name, 3600, RData::A(rdata::A::new(10, 0, 0, 1)));
        rrset.set_records(vec![record]);

        let cx = RrsetVerificationContext {
            query: &query,
            rrset: &rrset,
            options: DnsRequestOptions::default(),
            current_time: 0,
            mtl_ladders: &std::sync::Arc::from([]),
            dnskeys: &parking_lot::Mutex::default(),
        };

        let cache = ValidationCache::new(8);
        let before = Instant::now();
        cache.insert(
            Err(ProofError::new(
                Proof::Bogus,
                ProofErrorKind::Msg("forced bogus".into()),
            )),
            cx.key(ValidationPolicy::AnyValid),
            &cx,
        );

        let stored_until = cache
            .inner
            .lock()
            .get_mut(&cx.key(ValidationPolicy::AnyValid))
            .expect("entry just inserted")
            .0;
        let lifetime = stored_until.duration_since(before);
        assert!(
            // RFC 4035 §3.2:
            //   resolution failures MUST NOT be cached for longer than 5 minutes.
            lifetime <= Duration::from_secs(60 * 5),
            "Bogus validation cached for {lifetime:?}, must be <= 5m",
        );
    }

    /// Zone-wrap NSEC detection uses the intrinsic `next <= owner` property
    /// instead of relying on the SOA owner name.
    #[test]
    fn find_nsec_covering_record_zone_wrap() -> Result<(), ProtoError> {
        // A zone-wrap NSEC: last record in the zone points back to the zone apex.
        // `record.example. NSEC example.` covers everything > record.example.
        let nsec_name = Name::from_ascii("record.example.")?;
        let nsec_data = rdataNSEC::new(Name::from_ascii("example.")?, [A, NSEC, RRSIG]);
        let nsecs = [(&nsec_name, &nsec_data)];

        // A name canonically after the NSEC owner should be covered by the wrap.
        let covered = Name::from_ascii("zzzz.example.")?;
        assert!(find_nsec_covering_record(&covered, &nsecs).is_some());

        // A name canonically before the NSEC owner should NOT be covered.
        let not_covered = Name::from_ascii("aaa.example.")?;
        assert!(find_nsec_covering_record(&not_covered, &nsecs).is_none());

        Ok(())
    }

    /// Confirm that a wraparound NSEC record from a different zone won't be accepted as a covering
    /// NSEC record.
    #[test]
    fn find_nsec_covering_record_unrelated_zone() -> Result<(), ProtoError> {
        subscribe();
        // A zone-wrap NSEC record from a different zone.
        let nsecs = [(
            &Name::from_ascii("record.aaaaaa.")?,
            &rdataNSEC::new(Name::from_ascii("aaaaaa.")?, [A, NSEC, RRSIG]),
        )];

        // This should fail to find a covering record since the the NSEC record and the target name
        // are in different zones.
        assert_eq!(
            find_nsec_covering_record(&Name::from_ascii("zzzz.example.")?, &nsecs),
            None
        );

        Ok(())
    }

    /// Regression test for forged-SOA NXDOMAIN attack.
    ///
    /// An attacker harvests a legitimate signed NSEC `a.zone. -> b.zone.` and
    /// forges an unsigned SOA with owner `b.zone.` (the NSEC's next field).
    /// The old code would treat the gap NSEC as the zone-wrap record because
    /// `next == soa_name`, accepting the forged denial. The fix detects wrap
    /// via `next <= owner` which is false for `b > a`, so the NSEC does NOT
    /// cover the target and the proof must be Bogus.
    #[test]
    fn forged_soa_nxdomain_attack() -> Result<(), ProtoError> {
        subscribe();

        // Attacker-replayed NSEC: a.zone.test. -> b.zone.test.
        // This is NOT a zone-wrap NSEC because b > a.
        let nsec_name = Name::from_ascii("a.zone.test.")?;
        let nsec_data = rdataNSEC::new(Name::from_ascii("b.zone.test.")?, [A, NSEC, RRSIG]);
        let nsecs = [(&nsec_name, &nsec_data)];

        // Target: target.zone.test. (canonically > b.zone.test.)
        // The forged SOA has owner b.zone.test., so old code would match.
        // With the fix, this NSEC does not cover the target.
        let target = Name::from_ascii("target.zone.test.")?;
        assert!(find_nsec_covering_record(&target, &nsecs).is_none());

        // Full verify_nsec must also reject the forged denial.
        // The attacker's forged SOA at b.zone.test. is not Proof::Secure,
        // so find_soa_name won't return it. Even passing the forged SOA name
        // directly, the proof should be Bogus.
        assert_eq!(
            verify_nsec(
                &Query::query(Name::from_ascii("target.zone.test.")?, A),
                Some(&Name::from_ascii("b.zone.test.")?),
                ResponseCode::NXDomain,
                &[],
                &[(&nsec_name, &nsec_data)],
            ),
            Proof::Bogus
        );

        Ok(())
    }

    /// Ensure that the forged-SOA attack also fails for wildcard coverage.
    #[test]
    fn forged_soa_wildcard_attack() -> Result<(), ProtoError> {
        subscribe();

        // The attacker uses the same NSEC a.zone.test. -> b.zone.test. and
        // a forged SOA at b.zone.test. to try to prove wildcard non-existence.
        let nsec_name = Name::from_ascii("a.zone.test.")?;
        let nsec_data = rdataNSEC::new(Name::from_ascii("b.zone.test.")?, [A, NSEC, RRSIG]);
        let nsecs = [(&nsec_name, &nsec_data)];

        // *.zone.test. is canonically > b.zone.test. so the old code would
        // have treated the NSEC as covering it via the forged SOA match.
        let wildcard = Name::from_ascii("*.zone.test.")?;
        assert!(find_nsec_covering_record(&wildcard, &nsecs).is_none());

        Ok(())
    }

    /// Regression test for GHSA-896p-wpw8-vf4r.
    ///
    /// This scenario involves a parent zone with a wildcard record, a child zone with a wildcard
    /// record, and a network attacker that combines records retrieved from both name servers. The
    /// response claims to be a wildcard expansion of the parent zone's wildcard record, for a query
    /// that should instead have its response expanded from the child zone's wildcard record. It
    /// includes the NSEC record from the parent that is at the delegation point to the child zone.
    /// The issue was that the verifier accepted this NSEC record as a purported proof the child
    /// zone's wildcard record doesn't exist, though it can't prove anything about names directly
    /// descended from the delegation point.
    ///
    /// Parent zone:
    ///
    /// ```text
    /// com. SOA ...
    /// com. NS ...
    /// com. NSEC *.com. NS SOA RRSIG NSEC
    /// com. RRSIG SOA ...
    /// com. RRSIG NS ...
    /// com. RRSIG NSEC ...
    /// *.com. A 192.0.2.1
    /// *.com. NSEC example.com. A RRSIG NSEC
    /// *.com. RRSIG A ...
    /// *.com. RRSIG NSEC ...
    /// example.com. NS ...
    /// example.com. DS ...
    /// example.com. NSEC foobar.com. NS DS RRSIG NSEC
    /// example.com. RRSIG DS ...
    /// example.com. RRSIG NSEC ...
    /// foobar.com. NS ...
    /// foobar.com. NSEC com. NS RRSIG NSEC
    /// foobar.com. RRSIG NSEC ...
    /// ```
    ///
    /// Child zone:
    ///
    /// ```text
    /// example.com. SOA ...
    /// example.com. NS ...
    /// example.com. NSEC *.example.com. NS SOA RRSIG NSEC
    /// example.com. RRSIG SOA ...
    /// example.com. RRSIG NSEC ...
    /// *.example.com. A 192.0.2.2
    /// *.example.com. NSEC example.com. A RRSIG NSEC
    /// *.example.com. RRSIG A ...
    /// *.example.com. RRSIG NSEC ...
    /// ```
    #[test]
    fn nsec_invalid_wildcard_expansion_parent_nsec_record() -> Result<(), ProtoError> {
        subscribe();

        let parent_zone = Name::parse("com.", None)?;
        let child_zone = Name::parse("example.com.", None)?;
        let qname = Name::parse("www.example.com.", None)?;
        let query = Query::query(qname.clone(), A);
        let answers = [
            mark_secure(Record::from_rdata(
                qname.clone(),
                0,
                RData::A(Ipv4Addr::new(192, 0, 2, 1).into()),
            )),
            mark_secure(Record::from_rdata(
                qname.clone(),
                0,
                RData::DNSSEC(DNSSECRData::RRSIG(rdataRRSIG::from_sig(
                    SigInput {
                        type_covered: A,
                        algorithm: Algorithm::ECDSAP256SHA256,
                        num_labels: 1, // expanded from *.com.
                        original_ttl: 0,
                        sig_expiration: 0.into(),
                        sig_inception: 0.into(),
                        key_tag: 0,
                        signer_name: parent_zone.clone(),
                    },
                    Vec::new(),
                ))),
            )),
        ];
        // Both of these NSEC records are taken from the parent zone.
        let nsecs = [
            // Matching record for com.
            (
                &parent_zone,
                &rdataNSEC::new(Name::parse("*.com.", None)?, [NS, SOA, RRSIG, NSEC]),
            ),
            // Bogus proof of nonexistence of *.example.com.
            (
                &child_zone,
                &rdataNSEC::new(Name::parse("foobar.com.", None)?, [NS, DS, RRSIG, NSEC]),
            ),
        ];

        let result = verify_nsec(&query, None, ResponseCode::NoError, &answers, &nsecs);
        assert_eq!(result, Proof::Bogus);

        Ok(())
    }

    /// Set the proof on a record to Secure and return it.
    fn mark_secure(mut record: Record) -> Record {
        record.proof = Proof::Secure;
        record
    }
}
