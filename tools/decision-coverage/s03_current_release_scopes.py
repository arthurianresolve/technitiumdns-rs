#!/usr/bin/env python3
"""Relocate S03 release scope function anchors onto a current source inventory.

This report is deliberately a mapping aid. It does not classify source as
critical or noncritical and it does not transfer historical pair credit.
"""

import argparse
from collections import Counter, defaultdict
from copy import deepcopy
import gzip
import hashlib
import json
from pathlib import Path
import re
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools/reference'))
from verify_s03_refresh_inventory import validate as validate_inventory


LEGACY_MAP = ROOT / 'evidence/s03/release-scope-candidates-a7dd593.json'
LEGACY_MAP_SHA256 = 'a0121b33799e8bd1a5a529a6a3ac95e68320c3fa870c964f621962d32f9c6249'
SCOPES = ('S03-RECURSE', 'S03-UDP', 'S03-UDP-DEST', 'S03-EGRESS',
          'S03-EARLY', 'S03-TLS-POLICY')
DECISION_KINDS = {'if_condition', 'while_condition', 'match_guard',
                  'boolean_return', 'boolean_value'}
SOURCE_REVIEW_KINDS = DECISION_KINDS | {
    'condition_pattern', 'conditional_method', 'macro', 'attribute',
    'propagation', 'for_loop', 'match', 'match_pattern', 'let_else',
    'loop', 'repeat_region', 'break', 'negation', 'closure', 'async_block',
    'unparsed_expression', 'unparsed_item',
}
SOURCE_SITE_CONTROL_KINDS = DECISION_KINDS | {
    'condition_pattern', 'conditional_method', 'for_loop', 'match',
    'match_pattern', 'let_else', 'loop', 'repeat_region',
    'unparsed_expression', 'unparsed_item',
}
SOURCE_CONTEXT_KINDS = SOURCE_REVIEW_KINDS - SOURCE_SITE_CONTROL_KINDS
PROPOSED_OWNER_TO_SCOPE = {
    'S03-EARLY': 'S03-EARLY',
    'S03-CLIENT-ADMISSION': 'S03-EARLY',
    'S03-EGRESS': 'S03-EGRESS',
    'S03-TLS-POLICY': 'S03-TLS-POLICY',
    'S03-UDP': 'S03-UDP',
    'S03-UDP-DEST': 'S03-UDP-DEST',
}

# Current responsibilities added after the legacy line map. These are
# conservative function-level candidates; shared files and decisions remain
# pending independent scope review.
CURRENT_FUNCTION_OWNERS = (
    ('S03-RECURSE', 'crates/tdnsd/src/dns.rs', 'build_dispatcher',
     'Connect the native resolver and dispatcher selection path.'),
    ('S03-RECURSE', 'crates/tdnsd/src/dns.rs', 'resolve_selected',
     'Select the resolver route for the admitted DNS request.'),
    ('S03-RECURSE', 'crates/tdnsd/src/dns.rs', 'resolve',
     'Dispatch recursive resolution after local request admission.'),
    ('S03-RECURSE', 'crates/tdnsd/src/dns.rs', 'resolve_outcome',
     'Map resolver completion and failure into dispatcher outcomes.'),
    ('S03-RECURSE', 'crates/tdnsd/src/dns.rs', 'start_native',
     'Start the native resolver and connect it to DNS dispatch.'),
    ('S03-UDP', 'crates/tdns-engine/src/lib.rs', 'truncate_any',
     'Select truncated handling for UDP ANY queries.'),
    ('S03-UDP', 'crates/tdns-engine/src/lib.rs', 'encode',
     'Encode the final DNS reply for its client transport.'),
    ('S03-UDP', 'crates/tdns-wire/src/datagram.rs', 'truncated_reply',
     'Construct the bounded UDP truncation response.'),
    ('S03-UDP', 'crates/tdns-wire/src/datagram.rs', 'format_error',
     'Construct bounded format-error responses.'),
    ('S03-UDP', 'crates/tdns-wire/src/datagram.rs', 'reply',
     'Construct DNS replies with transport-specific metadata.'),
    ('S03-UDP', 'crates/tdns-wire/src/datagram.rs', 'reply_with_ede',
     'Add bounded extended error data to DNS replies.'),
    ('S03-UDP', 'crates/tdns-wire/src/datagram.rs', 'reconcile_edns',
     'Reconcile response EDNS options and payload limits.'),
    ('S03-UDP', 'crates/tdns-wire/src/datagram/encode.rs', 'encode_internal',
     'Encode DNS sections before applying the public UDP boundary.'),
    ('S03-UDP', 'crates/tdns-wire/src/datagram/encode.rs', 'encode_public',
     'Enforce the public DNS record boundary before encoding.'),
    ('S03-UDP', 'crates/tdns-wire/src/datagram/encode.rs', 'encode_public_udp',
     'Fit public replies to the negotiated UDP payload limit.'),
    ('S03-UDP', 'crates/tdns-wire/src/datagram/encode.rs', 'fits',
     'Measure a reply encoding against its UDP payload limit.'),
    ('S03-EARLY', 'crates/tdnsd/src/dns.rs', 'bind',
     'Bind DNS listener sockets before request dispatch.'),
    ('S03-EARLY', 'crates/tdnsd/src/dns.rs', 'client_admitted',
     'Apply DNS client admission before serving a request.'),
    ('S03-EARLY', 'crates/tdnsd/src/dns.rs', 'run',
     'Run listener tasks and their shutdown path.'),
    ('S03-EARLY', 'crates/tdnsd/src/main.rs', 'dns_address_arg',
     'Validate a DNS listener address from command-line input.'),
    ('S03-EGRESS', 'crates/tdnsd/src/dns.rs', 'base_forwarder',
     'Construct the explicit-peer forwarder and its transport settings.'),
    ('S03-EGRESS', 'crates/tdnsd/src/dns.rs', 'selected_peers',
     'Select the configured outbound peers for a resolver route.'),
    ('S03-EGRESS', 'crates/tdnsd/src/forwarding.rs', 'parse_https_peer',
     'Parse and validate an authenticated HTTPS peer.'),
    ('S03-EGRESS', 'crates/tdnsd/src/forwarding.rs', 'parse_tls_peer',
     'Parse and validate a named TLS peer.'),
    ('S03-EGRESS', 'crates/tdnsd/src/forwarding.rs', 'parse_peer',
     'Parse and validate the configured forwarder endpoint.'),
    ('S03-EGRESS', 'crates/tdnsd/src/forwarding.rs', 'parse_quic_peer',
     'Parse and validate the configured QUIC peer.'),
    ('S03-EGRESS', 'crates/tdnsd/src/forwarding.rs', 'read_ca',
     'Load and validate the forwarding CA input.'),
    ('S03-EGRESS', 'crates/tdnsd/src/forwarding.rs', 'cached_ca',
     'Reuse the cached forwarding trust material.'),
    ('S03-EGRESS', 'crates/tdns-resolver/src/backend.rs', 'new_connection',
     'Create outbound resolver connections with their configured transport.'),
    ('S03-EGRESS', 'crates/tdns-resolver/src/backend.rs', 'build',
     'Build a resolver client for the selected route.'),
    ('S03-EGRESS', 'crates/tdns-resolver/src/backend.rs', 'build_with_ecs',
     'Build an outbound resolver client with route ECS settings.'),
    ('S03-EGRESS', 'crates/tdns-resolver/src/lib.rs', 'for_tls_peer',
     'Construct an explicit TLS peer route.'),
    ('S03-EGRESS', 'crates/tdns-resolver/src/lib.rs', 'for_quic_peer',
     'Construct an explicit QUIC peer route.'),
    ('S03-EGRESS', 'crates/tdns-resolver/src/lib.rs', 'for_https_peer',
     'Construct an explicit HTTPS peer route.'),
    ('S03-EGRESS', 'crates/tdns-resolver/src/lib.rs', 'doq_exchange',
     'Exchange a DNS query over the configured DoQ route.'),
    ('S03-TLS-POLICY', 'crates/tdnsd/src/dns.rs', 'read_pem',
     'Load the configured TLS private-key or certificate input.'),
    ('S03-TLS-POLICY', 'crates/tdnsd/src/dns.rs', 'validate',
     'Validate TLS and listener configuration before activation.'),
    ('S03-TLS-POLICY', 'crates/tdnsd/src/forwarding.rs', 'parse_https_peer',
     'Validate HTTPS authority and certificate identity.'),
    ('S03-TLS-POLICY', 'crates/tdnsd/src/forwarding.rs', 'parse_tls_peer',
     'Validate named TLS authority and certificate identity.'),
    ('S03-UDP', 'crates/tdns-engine/src/lib.rs', 'new',
     'Enforce the DNS engine minimum UDP payload size before listener operation.'),
    ('S03-EGRESS', 'crates/tdns-resolver/src/backend.rs', 'usable',
     'Select a usable recursive resolver response for the configured backend.'),
    ('S03-EGRESS', 'crates/tdns-resolver/src/lib.rs', 'resolve_multi_direct',
     'Race configured upstream peers and select an accepted response.'),
    ('S03-EGRESS', 'crates/tdns-resolver/src/lib.rs', 'all_failed_response',
     'Construct the bounded result when every configured upstream peer fails.'),
    ('S03-EARLY', 'crates/tdns-resolver/src/lib.rs', 'admit_work',
     'Apply resolver work admission before recursive transport exchange.'),
    ('S03-UDP', 'crates/tdns-resolver/src/lib.rs', 'exchange',
     'Exchange a DNS request over the selected upstream transport.'),
    ('S03-EGRESS', 'crates/tdns-resolver/src/lib.rs', 'doh_response',
     'Validate and decode an HTTP DNS response.'),
    ('S03-EGRESS', 'crates/tdns-resolver/src/lib.rs', 'framed_exchange',
     'Exchange a DNS message using the configured length-framed stream.'),
    ('S03-EGRESS', 'crates/tdns-resolver/src/lib.rs', 'validate_peer',
     'Validate the selected upstream peer before exchange.'),
    ('S03-EGRESS', 'crates/tdns-resolver/src/lib.rs', 'map_io',
     'Map upstream transport errors into resolver outcomes.'),
    ('S03-EGRESS', 'crates/tdns-resolver/src/lib.rs', 'before_deadline',
     'Check whether upstream work remains within its configured deadline.'),
    ('S03-EGRESS', 'crates/tdns-resolver/src/lib.rs', 'record_multi_error',
     'Preserve the operational result while aggregating upstream peer failures.'),
    ('S03-EGRESS', 'crates/tdns-resolver/src/lib.rs', 'with_doh_reuse',
     'Configure reusable outbound DoH connection state for the selected peer.'),
    ('S03-EGRESS', 'crates/tdns-resolver/src/lib.rs', 'with_doq_reuse',
     'Configure reusable outbound DoQ connection state for the selected peer.'),
    ('S03-UDP', 'crates/tdns-wire/src/datagram/encode.rs', 'write',
     'Write DNS response sections into the bounded wire encoding.'),
    ('S03-UDP', 'crates/tdns-wire/src/datagram/encode.rs', 'unsigned_sections',
     'Select the unsigned DNS sections before bounded response encoding.'),
    ('S03-EARLY', 'crates/tdnsd/src/main.rs', 'main',
     'Select service, policy-check and authority command entry modes before daemon startup.'),
    ('S03-EARLY', 'crates/tdns-wire/src/datagram.rs', 'is_signed',
     'Recognize signed requests before ordinary recursive dispatch.'),
    ('S03-EGRESS', 'crates/tdns-wire/src/datagram.rs', 'encode_encrypted_query_with_padding',
     'Encode an encrypted upstream request with its configured EDNS padding.'),
    ('S03-EGRESS', 'crates/tdns-wire/src/datagram.rs', 'strip_edns_padding',
     'Remove encrypted-transport padding before interpreting the upstream reply.'),
    ('S03-EGRESS', 'crates/tdns-wire/src/datagram.rs', 'is_answer_to',
     'Correlate an upstream response with the request that was sent.'),
    ('S03-EGRESS', 'crates/tdns-wire/src/datagram.rs', 'response_ede',
     'Read extended DNS error data from an upstream response.'),
    ('S03-EGRESS', 'crates/tdns-wire/src/datagram.rs', 'discard_malformed_response_ede',
     'Discard malformed upstream extended error data before reply shaping.'),
    ('S03-EGRESS', 'crates/tdns-wire/src/datagram.rs', 'append_response_ede',
     'Append bounded upstream extended error data to the client reply.'),
    ('S03-RECURSE', 'crates/tdns-wire/src/datagram.rs', 'shape_recursive_response',
     'Shape a recursive upstream response for the client request.'),
)
SHARED_FUNCTION_OWNERS = (
    ('crates/tdnsd/src/dns.rs', 'namespace', ('S03-EGRESS',), ('S05-CACHE', 'S05-ECS'),
     'Route namespace identity isolates upstream selection and cache/ECS state.'),
    ('crates/tdns-resolver/src/backend.rs', 'send', ('S03-EGRESS',), ('S05-ECS', 'S05-VALIDATION'),
     'Native upstream request construction combines transport dispatch with ECS and validation inputs.'),
    ('crates/tdns-resolver/src/backend.rs', 'rebind_forwarded_chain', ('S03-EGRESS',),
     ('S05-VALIDATION',),
     'Native forwarded response handling combines upstream identity with validated alias-chain checks.'),
    ('crates/tdns-resolver/src/lib.rs', 'resolve_first_success',
     ('S03-RECURSE', 'S03-EGRESS'), ('S05-CACHE', 'S05-SHARING', 'S05-STALE'),
     'Multi-peer dispatch combines recursive routing, egress selection and resolver cache paths.'),
    ('crates/tdns-resolver/src/lib.rs', 'resolve_multi_shared',
     ('S03-EGRESS',), ('S05-CACHE', 'S05-SHARING', 'S05-STALE'),
     'Multi-peer shared work combines upstream dispatch with cache and stale response paths.'),
    ('crates/tdns-resolver/src/lib.rs', 'resolve',
     ('S03-RECURSE', 'S03-EGRESS'), ('S05-CACHE', 'S05-SHARING', 'S05-STALE'),
     'Resolver entry combines recursive dispatch, selected-peer transport and cache handling.'),
    ('crates/tdns-resolver/src/lib.rs', 'cached_answer',
     ('S03-EGRESS',), ('S05-CACHE', 'S05-ECS'),
     'Cached answer rebinding interacts with the configured egress and ECS cache scope.'),
    ('crates/tdns-resolver/src/lib.rs', 'stale_answer',
     ('S03-EGRESS',), ('S05-ECS', 'S05-STALE'),
     'Stale response selection combines egress identity, ECS scope and stale policy.'),
    ('crates/tdns-resolver/src/lib.rs', 'multi_cached_answer',
     ('S03-EGRESS',), ('S05-CACHE', 'S05-ECS'),
     'Multi-peer cache answer selection shares upstream identity and ECS cache scope.'),
    ('crates/tdns-resolver/src/lib.rs', 'multi_stale_answer',
     ('S03-EGRESS',), ('S05-ECS', 'S05-STALE'),
     'Multi-peer stale selection shares upstream identity, ECS scope and stale policy.'),
    ('crates/tdns-resolver/src/lib.rs', 'resolve_shared',
     ('S03-EGRESS',), ('S05-CACHE', 'S05-SHARING', 'S05-STALE'),
     'Shared resolver workers combine upstream exchange with cache refresh and waiter state.'),
    ('crates/tdns-resolver/src/lib.rs', 'resolve_inner',
     ('S03-EARLY', 'S03-RECURSE', 'S03-EGRESS'),
     ('S05-CACHE', 'S05-ECS', 'S05-SHARING'),
     'Core resolver execution combines admission, recursive dispatch, egress, ECS and cache publication.'),
    ('crates/tdns-resolver/src/backend.rs', 'request',
     ('S03-EGRESS',), ('S05-CACHE', 'S05-ECS', 'S05-VALIDATION'),
     'Backend request preparation combines egress configuration with cache, ECS and validation inputs.'),
    ('crates/tdns-resolver/src/backend.rs', 'translate',
     ('S03-EGRESS',), ('S05-CACHE',),
     'Backend response translation combines egress result handling with cache response state.'),
    ('crates/tdns-resolver/src/lib.rs', 'with_protocol_and_eviction',
     ('S03-EARLY',), ('S05-CACHE',),
     'Transport protocol configuration shares an implementation with cache eviction policy.'),
)
OTHER_SCOPE_FUNCTION_DISPOSITIONS = (
    ('crates/tdns-engine/src/lib.rs', ('blocking_decision',), ('S04-ALLOW', 'S04-ROUTE'),
     'Apply S04 core and advanced blocking precedence to the admitted query.'),
    ('crates/tdns-resolver/src/backend.rs',
     ('accepted_ecs', 'lookup'), ('S05-ECS', 'S05-CACHE'),
     'Select native resolver ECS variants and their bounded cache owners.'),
    ('crates/tdns-resolver/src/backend.rs',
     ('matches_iterative_negative', 'translate_iterative', 'forward_error',
      'recover_negative_chain', 'translate', 'negative'),
     ('S05-VALIDATION', 'S05-CACHE'),
     'Normalize iterative and forwarded negative results while preserving validation and cache semantics.'),
    ('crates/tdns-resolver/src/backend.rs',
     ('recursor_cache_snapshots', 'resolver_cache_snapshots', 'append'),
     ('S01-RESOURCE',),
     'Collect Hickory resolver owner snapshots and report availability for S01 resource accounting.'),
    ('crates/tdns-resolver/src/lib.rs', ('contains', 'remember', 'update_persistent_cache_policy'),
     ('S05-CACHE',),
     'Manage bounded invalid-response and persistent resolver cache state.'),
    ('crates/tdns-resolver/src/lib.rs',
     ('with_stale_policy', 'record_multi_refresh', 'record_refresh_failure'),
     ('S05-STALE', 'S05-CACHE'),
     'Apply stale policy and record refresh success or failure in resolver cache state.'),
    ('crates/tdns-resolver/src/lib.rs', ('cache_lookup_address',),
     ('S05-ECS',),
     'Select a cache lookup address from client ECS and client address inputs.'),
    ('crates/tdns-resolver/src/lib.rs', ('persist_cache',),
     ('S01-RESOURCE', 'S05-CACHE'),
     'Persist bounded resolver cache state and account its lifecycle.'),
    ('crates/tdns-wire/src/datagram.rs',
     ('decode_with_budget', 'single_question', 'within_decode_budget', 'read_sections'),
     ('S02-DECODE',),
     'Bound and validate DNS wire decoding before the request enters transport dispatch.'),
    ('crates/tdns-wire/src/datagram.rs',
     ('ecs_option', 'request_ecs', 'with_ecs_source_cap', 'set_response_ecs',
      'without_request_ecs'),
     ('S05-ECS',),
     'Normalize, cap and return EDNS Client Subnet state for resolver cache and retry paths.'),
    ('crates/tdns-wire/src/datagram.rs',
     ('dnssec_failure_reply', 'check_positive_a_answer', 'shape_validated_a_response',
      'shape_checking_disabled_bogus_a_response', 'shape_checking_disabled_bogus_edns_a_response'),
     ('S05-VALIDATION',),
     'Shape and admit DNSSEC validation outcomes and their proof-bearing replies.'),
    ('crates/tdns-wire/src/datagram.rs',
     ('cacheable_unsigned_a_ttl', 'cacheable_unsigned_address_ttl',
      'cacheable_unsigned_negative_ttl', 'cacheable_unsigned_negative_address_ttl',
      'eligible_unsigned_a_cache_query', 'eligible_unsigned_address_cache_query',
      'rebind_cached_unsigned_a_after', 'rebind_cached_unsigned_address_after',
      'rebind_cached_unsigned_negative_after', 'rebind_cached_unsigned_negative_address_after'),
     ('S05-CACHE', 'S05-ECS'),
     'Admit unsigned answer shapes and rebind cache entries to client and ECS scope.'),
    ('crates/tdns-wire/src/datagram.rs',
     ('definitive_unsigned_refresh', 'rebind_stale_unsigned'),
     ('S05-STALE', 'S05-CACHE'),
     'Identify definitive unsigned refreshes and shape stale cache replies.'),
    ('crates/tdns-wire/src/datagram.rs',
     ('rebind_shared_unsigned_a', 'unsigned_a_sharing_key_at_limit',
      'rebind_shared_unsigned_a_at_limit'),
     ('S05-SHARING', 'S05-CACHE'),
     'Rebind shared resolver answers to callers under cache and sharing limits.'),
    ('crates/tdns-wire/src/datagram.rs', ('fit_response_ede_count', 'clear_response_ede'),
     ('S05-STALE', 'S05-CACHE'),
     'Bound response diagnostics while preserving stale and cache reply policy.'),
    ('crates/tdnsd/src/dns.rs',
     ('persist_cache_periodically', 'persist_native_cache_periodically'),
     ('S01-RESOURCE', 'S05-CACHE'),
     'Run native and explicit resolver persistence under S01 lifecycle accounting.'),
    ('crates/tdnsd/src/dns.rs', ('check_policy',),
     ('S04-ALLOW', 'S04-ROUTE'),
     'Run policy-only query evaluation for the S04 core and advanced policies.'),
    ('crates/tdnsd/src/main.rs', ('authority_command',),
     ('S06-ONLINE-PUBLISH',),
     'Validate and publish authority preview or approval operations under S06 rules.'),
    ('crates/tdnsd/src/main.rs',
     ('write_quic_resource_report', 'write_resource_report',
      'write_native_persistent_cache_report', 'write_client_admission_report',
      'resident_bytes', 'write_process_descriptor_report', 'process_descriptor_counts'),
     ('S01-RESOURCE',),
     'Collect and render resolver, cache, admission, QUIC and process resource ownership.'),
)

# These source changes are visible in the pinned source history. They remain
# candidate relocations until an independent source reviewer confirms them.
RELOCATIONS = {
    ('crates/tdns-wire/src/datagram.rs', 'encode_exact'):
        ('crates/tdns-wire/src/datagram/encode.rs', 'fits', 'encoding helper moved and was renamed'),
    ('crates/tdns-wire/src/datagram.rs', 'encode_public_udp'):
        ('crates/tdns-wire/src/datagram/encode.rs', 'encode_public_udp', 'UDP encoder moved to child module'),
    ('crates/tdns-transport/src/doh_pool.rs', 'recycle'):
        ('crates/tdns-transport/src/connection_pool/exclusive.rs', 'recycle',
         'pool recycling moved to shared exclusive-pool implementation'),
}


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def contains(outer, inner):
    """Whether the inclusive source-coordinate span `inner` is inside `outer`."""
    return tuple(outer[:2]) <= tuple(inner[:2]) and tuple(inner[2:]) <= tuple(outer[2:])


def facts_by_function(file):
    return [fact for fact in file['source_facts'] if fact['kind'] == 'function_body']


def source_fact_candidates(file, site_span):
    """Keep control facts precise and retain a compact fallback for opaque sites."""
    site_span = tuple(site_span)
    direct = []
    context = []
    for fact in file['source_facts']:
        if fact['kind'] not in SOURCE_REVIEW_KINDS:
            continue
        fact_span = tuple(fact['location']['span'])
        if fact_span == site_span:
            relation = 'exact'
        elif contains(fact_span, site_span):
            relation = 'enclosing'
        elif contains(site_span, fact_span):
            relation = 'nested'
        elif fact_span[:2] < site_span[2:] and site_span[:2] < fact_span[2:]:
            relation = 'overlap'
        else:
            continue
        record = dict(id=fact['id'], kind=fact['kind'], relation=relation,
                      span=list(fact_span))
        (direct if fact['kind'] in SOURCE_SITE_CONTROL_KINDS else context).append(record)
    if direct:
        return direct
    if not context:
        return []
    relation_order = {'exact': 0, 'enclosing': 1, 'nested': 2, 'overlap': 3}
    best_rank = min((relation_order[row['relation']],
                     tuple(row['span'][2:]) > tuple(row['span'][:2]) and
                     (row['span'][2] - row['span'][0]) * 100000 + row['span'][3] - row['span'][1]
                     or 0)
                    for row in context)
    return [row for row in context
            if (relation_order[row['relation']],
                tuple(row['span'][2:]) > tuple(row['span'][:2]) and
                (row['span'][2] - row['span'][0]) * 100000 + row['span'][3] - row['span'][1]
                or 0) == best_rank]


def source_context_kinds(file, site_span):
    """Summarize surrounding non-control syntax without duplicating broad spans."""
    site_span = tuple(site_span)
    kinds = set()
    for fact in file['source_facts']:
        if fact['kind'] not in SOURCE_CONTEXT_KINDS:
            continue
        fact_span = tuple(fact['location']['span'])
        if (fact_span == site_span or contains(fact_span, site_span) or
                contains(site_span, fact_span) or
                fact_span[:2] < site_span[2:] and site_span[:2] < fact_span[2:]):
            kinds.add(fact['kind'])
    return sorted(kinds)


def validate_site_source_facts(site):
    kinds = site['source_context_kinds']
    if (not isinstance(kinds, list) or kinds != sorted(set(kinds)) or
            any(kind not in SOURCE_CONTEXT_KINDS for kind in kinds)):
        raise ValueError('current S03 release map source context kind summary differs')
    facts = site['source_fact_candidates']
    if not isinstance(facts, list):
        raise ValueError('current S03 release map source-fact candidates differ')
    for fact in facts:
        if (fact['kind'] not in SOURCE_REVIEW_KINDS or
                fact['relation'] not in ('exact', 'enclosing', 'nested', 'overlap') or
                not isinstance(fact['span'], list) or len(fact['span']) != 4 or
                any(type(value) is not int or value < 1 for value in fact['span'])):
            raise ValueError('current S03 release map source-fact candidate identity differs')


def crosswalk_summary(sites):
    exact_decisions = 0
    exact_condition_sites = 0
    nested_condition_sites = 0
    overlap_condition_sites = 0
    missing_condition_sites = 0
    ambiguous_exact_condition_sites = 0
    for site in sites:
        facts = site['source_fact_candidates']
        exact_decisions_for_site = [fact for fact in facts
                                    if fact['relation'] == 'exact' and fact['kind'] in DECISION_KINDS]
        exact_conditions_for_site = [fact for fact in facts
                                     if fact['relation'] == 'exact' and fact['kind'] in (
                                         DECISION_KINDS | {'condition_pattern', 'conditional_method'})]
        condition_kinds = (DECISION_KINDS | {'condition_pattern', 'conditional_method',
                                             'match_pattern', 'match', 'let_else',
                                             'for_loop', 'loop', 'repeat_region',
                                             'unparsed_expression', 'unparsed_item'})
        nested_conditions_for_site = [fact for fact in facts
                                      if fact['kind'] in condition_kinds and
                                      fact['relation'] in ('enclosing', 'nested')]
        overlap_conditions_for_site = [fact for fact in facts
                                       if fact['kind'] in condition_kinds and fact['relation'] == 'overlap']
        exact_decisions += bool(exact_decisions_for_site)
        exact_condition_sites += bool(exact_conditions_for_site)
        nested_condition_sites += bool(nested_conditions_for_site and not exact_conditions_for_site)
        overlap_condition_sites += bool(overlap_conditions_for_site and
                                        not exact_conditions_for_site and not nested_conditions_for_site)
        missing_condition_sites += not bool(
            exact_conditions_for_site or nested_conditions_for_site or overlap_conditions_for_site)
        ambiguous_exact_condition_sites += len(exact_conditions_for_site) > 1
    return dict(
        compiled_source_spans=len(sites),
        sites_with_exact_decision_fact=exact_decisions,
        sites_with_exact_condition_fact=exact_condition_sites,
        sites_with_only_enclosing_or_nested_condition_facts=nested_condition_sites,
        sites_with_only_overlapping_condition_facts=overlap_condition_sites,
        sites_without_condition_fact_candidate=missing_condition_sites,
        sites_with_multiple_exact_condition_facts=ambiguous_exact_condition_sites,
        status='source span crosswalk only; condition identity and critical ownership review remain open')


def collect(binary, profile, inventory_path):
    inventory_bytes = inventory_path.read_bytes()
    inventory = json.loads(gzip.decompress(inventory_bytes))
    validate_inventory(inventory, require_current=True)
    legacy_bytes = LEGACY_MAP.read_bytes()
    if hashlib.sha256(legacy_bytes).hexdigest() != LEGACY_MAP_SHA256:
        raise ValueError('legacy S03 scope map changed; review its anchors before relocation')
    legacy = json.loads(legacy_bytes)
    binary = binary.resolve()
    profile = profile.resolve()
    inventory_path = inventory_path.resolve()
    build = inventory['build']
    if sha(binary) != build['binary_sha256']:
        raise ValueError('instrumented daemon differs from current inventory')
    expected_profile = build['retained_sha256']['inventory.profdata']
    if sha(profile) != expected_profile:
        raise ValueError('startup profile differs from current inventory')
    source_commit = build['source_commit']
    if build['configuration'] != ('Linux x86_64 default-feature optimized tdnsd; optional condition mapper; '
                                  'no pair or denominator credit'):
        raise ValueError('current inventory is not the selected S03 release configuration')

    selected = defaultdict(lambda: defaultdict(set))
    for scope in SCOPES:
        for site in legacy['scopes'][scope]['sites']:
            selected[scope][site['path']].add(site['nearest_function'])

    relevant_paths = set()
    source_selection_basis = defaultdict(set)
    proposed_file_scopes = defaultdict(set)
    for path, file in inventory['files'].items():
        for owner in file['proposed_owners']:
            scope = PROPOSED_OWNER_TO_SCOPE.get(owner)
            if scope:
                proposed_file_scopes[path].add(scope)
                relevant_paths.add(path)
                source_selection_basis[path].add('current inventory S03 file-owner proposal')
            if owner == 'shared-S03-S05':
                relevant_paths.add(path)
                source_selection_basis[path].add('current inventory shared S03/S05 file-owner proposal')

    relocations = []
    candidate_functions = defaultdict(dict)
    legacy_candidate_functions = defaultdict(dict)
    unresolved_selectors = []
    selector_resolutions = defaultdict(list)
    for scope in SCOPES:
        for path, names in sorted(selected[scope].items()):
            relevant_paths.add(path)
            source_selection_basis[path].add('legacy S03 function anchor path')
            for name in sorted(names):
                candidate_path, candidate_name = path, name
                relocation = RELOCATIONS.get((path, name))
                if relocation:
                    candidate_path, candidate_name, reason = relocation
                    relevant_paths.add(candidate_path)
                    source_selection_basis[candidate_path].add('legacy S03 function anchor relocation target')
                    relocations.append(dict(scope=scope, from_path=path, from_function=name,
                                            to_path=candidate_path, to_function=candidate_name,
                                            reason=reason,
                                            status='candidate relocation; independent review required'))
                file = inventory['files'].get(candidate_path)
                matches = [] if file is None else [fact for fact in facts_by_function(file)
                                                    if fact['detail']['name'] == candidate_name]
                if not matches:
                    selector_resolutions[scope].append(dict(
                        legacy_path=path, legacy_function=name,
                        current_path=candidate_path, current_function=candidate_name,
                        current_source_sha256=inventory['files'].get(candidate_path, {}).get('source_sha256'),
                        current_bodies=[], resolution='unresolved'))
                    unresolved_selectors.append(dict(scope=scope, path=path, function=name,
                                                     candidate_path=candidate_path,
                                                     candidate_function=candidate_name,
                                                     status='no current source function match'))
                    continue
                legacy_candidate_functions[scope].setdefault(candidate_path, {})[candidate_name] = matches
                candidate_functions[scope].setdefault(candidate_path, {})[candidate_name] = matches
                selector_resolutions[scope].append(dict(
                    legacy_path=path, legacy_function=name,
                    current_path=candidate_path, current_function=candidate_name,
                    current_source_sha256=inventory['files'][candidate_path]['source_sha256'],
                    current_bodies=[dict(body_span=body['location']['span'],
                                         signature_span=body['detail']['signature']['span'])
                                    for body in matches],
                    resolution=('candidate relocation' if relocation else 'name anchor matched; scope review pending')))

    current_function_candidates = defaultdict(dict)
    shared_function_candidates = defaultdict(dict)
    function_owner_proposals = []
    for scope, path, name, reason in CURRENT_FUNCTION_OWNERS:
        if scope not in SCOPES or not reason.strip():
            raise ValueError(f'invalid current function ownership proposal: {scope} {path} {name}')
        relevant_paths.add(path)
        source_selection_basis[path].add('current S03 function ownership proposal')
        file = inventory['files'].get(path)
        matches = [] if file is None else [fact for fact in facts_by_function(file)
                                            if fact['detail']['name'] == name]
        bodies = [dict(body_span=body['location']['span'],
                       signature_span=body['detail']['signature']['span']) for body in matches]
        current_hash = None if file is None else file['source_sha256']
        match_status = ('no current source function match' if not matches else
                        'ambiguous duplicate source function name' if len(matches) > 1 else
                        'unique current source function match')
        function_owner_proposals.append(dict(
            scope=scope, path=path, function=name, reason=reason,
            current_source_sha256=current_hash, current_bodies=bodies,
            match_status=match_status,
            proposal_class='single-owner candidate',
            other_scope_proposals=[],
            ownership_status='candidate scope; independent source and scope review pending',
            included_in_scope_mapping=bool(matches)))
        if not matches:
            continue
        current_function_candidates[scope].setdefault(path, {})[name] = matches
        previous = candidate_functions[scope].get(path, {}).get(name)
        if previous is not None and [body['location']['span'] for body in previous] != [
                body['location']['span'] for body in matches]:
            raise ValueError(f'current owner proposal conflicts with legacy function anchor: {scope} {path} {name}')
        candidate_functions[scope].setdefault(path, {})[name] = matches

    unresolved_function_owners = []
    for path, name, scopes, other_scopes, reason in SHARED_FUNCTION_OWNERS:
        if not set(scopes) <= set(SCOPES) or not other_scopes or not reason.strip():
            raise ValueError(f'invalid shared function ownership record: {path} {name}')
        relevant_paths.add(path)
        source_selection_basis[path].add('current shared function ownership proposal')
        file = inventory['files'].get(path)
        matches = [] if file is None else [fact for fact in facts_by_function(file)
                                            if fact['detail']['name'] == name]
        bodies = [dict(body_span=body['location']['span'],
                       signature_span=body['detail']['signature']['span']) for body in matches]
        current_hash = None if file is None else file['source_sha256']
        match_status = ('no current source function match' if not matches else
                        'ambiguous duplicate source function name' if len(matches) > 1 else
                        'unique current source function match')
        unresolved_function_owners.append(dict(
            path=path, function=name, proposed_s03_scopes=list(scopes),
            other_scope_proposals=list(other_scopes), reason=reason,
            current_source_sha256=current_hash, current_bodies=bodies,
            match_status=match_status,
            ownership_status='shared scope candidates retained; primary owner review pending'))
        if not matches:
            continue
        for scope in scopes:
            function_owner_proposals.append(dict(
                scope=scope, path=path, function=name, reason=reason,
                current_source_sha256=current_hash, current_bodies=bodies,
                match_status=match_status, proposal_class='shared-owner candidate',
                other_scope_proposals=list(other_scopes),
                ownership_status='shared scope candidate; independent primary-owner review pending',
                included_in_scope_mapping=True))
            shared_function_candidates[scope].setdefault(path, {})[name] = matches
            previous = candidate_functions[scope].get(path, {}).get(name)
            if previous is not None and [body['location']['span'] for body in previous] != [
                    body['location']['span'] for body in matches]:
                raise ValueError(f'shared owner proposal conflicts with another function anchor: {scope} {path} {name}')
            candidate_functions[scope].setdefault(path, {})[name] = matches

    source_facts_by_scope = defaultdict(dict)
    for path, scopes in proposed_file_scopes.items():
        for scope in scopes:
            for fact in inventory['files'][path]['source_facts']:
                if fact['kind'] in SOURCE_REVIEW_KINDS:
                    source_facts_by_scope[scope][path, fact['id']] = (path, fact)
    for scope, paths in candidate_functions.items():
        for path, functions in paths.items():
            file = inventory['files'][path]
            for name, bodies in functions.items():
                for body in bodies:
                    start, end = body['location']['bytes']
                    for fact in file['source_facts']:
                        if fact['kind'] in SOURCE_REVIEW_KINDS:
                            fact_start, fact_end = fact['location']['bytes']
                            if start <= fact_start and fact_end <= end:
                                source_facts_by_scope[scope][path, fact['id']] = (path, fact)

    scope_sites = defaultdict(dict)
    site_memberships = defaultdict(set)
    site_scope_basis = defaultdict(lambda: defaultdict(set))
    for site in inventory['sites']:
        path = site['path']
        key = (path, tuple(site['span']))
        for scope in proposed_file_scopes.get(path, ()):
            scope_sites[scope][key] = site
            site_memberships[key].add(scope)
            site_scope_basis[key][scope].add('current inventory file-owner proposal')
    for scope, paths in legacy_candidate_functions.items():
        for path, functions in paths.items():
            for site in inventory['sites']:
                if site['path'] != path:
                    continue
                owners = [body for bodies in functions.values() for body in bodies
                          if contains(body['location']['span'], site['span'])]
                if not owners:
                    continue
                key = (path, tuple(site['span']))
                scope_sites[scope][key] = site
                site_memberships[key].add(scope)
                site_scope_basis[key][scope].add('legacy function anchor relocated by name')
    for scope, paths in current_function_candidates.items():
        for path, functions in paths.items():
            for site in inventory['sites']:
                if site['path'] != path:
                    continue
                owners = [body for bodies in functions.values() for body in bodies
                          if contains(body['location']['span'], site['span'])]
                if not owners:
                    continue
                key = (path, tuple(site['span']))
                scope_sites[scope][key] = site
                site_memberships[key].add(scope)
                site_scope_basis[key][scope].add('current function ownership proposal')
    for scope, paths in shared_function_candidates.items():
        for path, functions in paths.items():
            for site in inventory['sites']:
                if site['path'] != path:
                    continue
                owners = [body for bodies in functions.values() for body in bodies
                          if contains(body['location']['span'], site['span'])]
                if not owners:
                    continue
                key = (path, tuple(site['span']))
                scope_sites[scope][key] = site
                site_memberships[key].add(scope)
                site_scope_basis[key][scope].add('shared current function ownership proposal')

    candidate_sites = []
    for key in sorted({key for sites in scope_sites.values() for key in sites}):
        path, span = key
        site = next(scope_sites[scope][key] for scope in SCOPES if key in scope_sites[scope])
        owners = sorted({body['detail']['name'] for body in facts_by_function(inventory['files'][path])
                         if contains(body['location']['span'], span)})
        candidate_sites.append(dict(path=path, span=list(span), scopes=sorted(site_memberships[key]),
                                     scope_basis={scope: sorted(bases)
                                                  for scope, bases in sorted(site_scope_basis[key].items())},
                                     source_functions=owners,
                                     source_fact_candidates=source_fact_candidates(
                                         inventory['files'][path], span),
                                     source_context_kinds=source_context_kinds(
                                         inventory['files'][path], span),
                                     llvm_file_records=site['llvm_file_records'],
                                     compiled_occurrences=[dict(symbol=symbol, branch_index=index)
                                                           for symbol, index in site['compiled_occurrences']],
                                     named_folded_records=site['named_folded_records'],
                                     unresolved_file_records=site['unresolved_file_records']))

    candidate_symbols = {occurrence['symbol'] for site in candidate_sites
                         for occurrence in site['compiled_occurrences']}
    compiled_function_linkage = {
        symbol: dict(name_ref=inventory['functions'][symbol]['name_ref'],
                     startup_entries=inventory['functions'][symbol]['startup_entries'],
                     measurement_status=inventory['functions'][symbol]['measurement_status'],
                     linked=inventory['functions'][symbol]['linked'])
        for symbol in sorted(candidate_symbols)
    }

    scope_reports = {}
    for scope in SCOPES:
        sites = list(scope_sites[scope].values())
        source_facts = list(source_facts_by_scope[scope].values())
        fact_counts = Counter(fact['kind'] for _, fact in source_facts)
        symbols = {symbol for site in sites for symbol, _ in site['compiled_occurrences']}
        scope_reports[scope] = dict(
            legacy_function_anchors=sum(len(names) for names in selected[scope].values()),
            function_anchors=selector_resolutions[scope],
            proposed_whole_file_sources=sum(scope in scopes for scopes in proposed_file_scopes.values()),
            proposed_whole_file_compiled_spans=sum(
                sum(scope in site_memberships.get((path, tuple(site['span'])), ())
                    and 'current inventory file-owner proposal' in site_scope_basis[path, tuple(site['span'])][scope]
                    for site in inventory['sites'] if site['path'] == path)
                for path, scopes in proposed_file_scopes.items() if scope in scopes),
            current_function_bodies=sum(len(bodies) for functions in candidate_functions[scope].values()
                                        for bodies in functions.values()),
            ambiguous_function_names=sum(1 for functions in candidate_functions[scope].values()
                                         for bodies in functions.values() if len(bodies) > 1),
            source_review_facts=len(source_facts),
            source_decision_facts=sum(fact_counts[k] for k in DECISION_KINDS),
            source_fact_kinds=dict(sorted(fact_counts.items())),
            compiled_source_spans=len(sites),
            compiled_occurrences=sum(len(site['compiled_occurrences']) for site in sites),
            unique_compiled_symbols=len(symbols),
            ambiguous_mapping_symbols=sum(len(compiled_function_linkage[symbol]['linked']['mappings']) != 1
                                          for symbol in symbols),
            counterless_symbols=sum(not compiled_function_linkage[symbol]['linked']['counter_records']
                                    for symbol in symbols),
            llvm_file_records=sum(site['llvm_file_records'] for site in sites),
            named_folded_records=sum(len(site['named_folded_records']) for site in sites),
            unresolved_file_records=sum(site['unresolved_file_records'] for site in sites),
        )

    transport_unmapped = []
    selected_names = defaultdict(set)
    for scope, paths in candidate_functions.items():
        for path, functions in paths.items():
            for name in functions:
                selected_names[path].add(name)
    for path, file in sorted(inventory['files'].items()):
        if not path.startswith('crates/tdns-transport/src/'):
            continue
        funcs = facts_by_function(file)
        mapped = selected_names[path]
        unselected = sorted({body['detail']['name'] for body in funcs
                             if body['detail']['name'] not in mapped
                             and any(site['path'] == path and contains(body['location']['span'], site['span'])
                                     for site in inventory['sites'])})
        if unselected:
            transport_unmapped.append(dict(path=path, functions=unselected,
                                           proposed_scopes=sorted(proposed_file_scopes.get(path, ()))))

    mapped_keys = {key for sites in scope_sites.values() for key in sites}
    unmapped_candidate_source = []
    for path in sorted(relevant_paths):
        for site in inventory['sites']:
            if site['path'] == path and (path, tuple(site['span'])) not in mapped_keys:
                unmapped_candidate_source.append(dict(path=path, span=site['span'],
                                                       source_functions=sorted({
                                                           body['detail']['name']
                                                           for body in facts_by_function(inventory['files'][path])
                                                           if contains(body['location']['span'], site['span'])}),
                                                       source_fact_candidates=source_fact_candidates(
                                                           inventory['files'][path], site['span']),
                                                       source_context_kinds=source_context_kinds(
                                                           inventory['files'][path], site['span']),
                                                       compiled_occurrences=[
                                                           dict(symbol=symbol, branch_index=index)
                                                           for symbol, index in site['compiled_occurrences']],
                                                       llvm_file_records=site['llvm_file_records'],
                                                       compiled_occurrence_count=len(site['compiled_occurrences'])))

    other_scope_owners = {}
    for path, names, scopes, reason in OTHER_SCOPE_FUNCTION_DISPOSITIONS:
        relevant_paths.add(path)
        source_selection_basis[path].add('current other-slice function disposition proposal')
        for name in names:
            key = path, name
            if key in other_scope_owners:
                raise ValueError(f'duplicate other-scope function disposition: {path} {name}')
            other_scope_owners[key] = (scopes, reason)

    other_scope_function_dispositions = []
    for (path, name), (scopes, reason) in sorted(other_scope_owners.items()):
        file = inventory['files'].get(path)
        matches = [] if file is None else [body for body in facts_by_function(file)
                                            if body['detail']['name'] == name]
        other_scope_function_dispositions.append(dict(
            path=path, function=name, candidate_scopes=list(scopes), reason=reason,
            current_source_sha256=None if file is None else file['source_sha256'],
            current_bodies=[dict(body_span=body['location']['span'],
                                 signature_span=body['detail']['signature']['span'])
                            for body in matches],
            match_status=('no current source function match' if not matches else
                          'ambiguous duplicate source function name' if len(matches) > 1 else
                          'unique current source function match'),
            status='candidate non-S03 scope; independent source and owner review pending'))

    out_of_s03_scope_candidate_sites = []
    shared_source_sites_pending_owner_review = []
    unresolved_selected_source_sites = []
    for site in unmapped_candidate_source:
        path = site['path']
        file = inventory['files'][path]
        containing = [body for body in facts_by_function(file)
                      if contains(body['location']['span'], site['span'])]
        nearest = min(containing, key=lambda body: (
            body['location']['bytes'][1] - body['location']['bytes'][0],
            body['detail']['name'])) if containing else None
        key = None if nearest is None else (path, nearest['detail']['name'])
        disposition = None if key is None else other_scope_owners.get(key)
        if disposition is None:
            unresolved = dict(**site)
            unresolved['enclosing_function'] = None if nearest is None else nearest['detail']['name']
            unresolved['owner_proposals'] = inventory['files'][path]['proposed_owners']
            unresolved['source_selection_basis'] = sorted(source_selection_basis[path])
            if 'shared-S03-S05' in inventory['files'][path]['proposed_owners']:
                unresolved['status'] = 'shared S03/S05 source site; function ownership requires review'
                shared_source_sites_pending_owner_review.append(unresolved)
            else:
                unresolved['status'] = 'selected S03 source site; function ownership requires review'
                unresolved_selected_source_sites.append(unresolved)
            continue
        scopes, reason = disposition
        out_of_s03_scope_candidate_sites.append(dict(
            **site, enclosing_function=nearest['detail']['name'],
            owner_body_span=nearest['location']['span'],
            candidate_scopes=list(scopes), disposition_reason=reason,
            status='candidate non-S03 scope; independent source and owner review pending'))

    outside_s03_review_path_sites = []
    for site in inventory['sites']:
        if site['path'] in relevant_paths:
            continue
        file = inventory['files'][site['path']]
        containing = [body for body in facts_by_function(file)
                      if contains(body['location']['span'], site['span'])]
        nearest = min(containing, key=lambda body: (
            body['location']['bytes'][1] - body['location']['bytes'][0],
            body['detail']['name'])) if containing else None
        outside_s03_review_path_sites.append(dict(
            path=site['path'], span=site['span'],
            source_functions=[] if nearest is None else [nearest['detail']['name']],
            owner_proposals=file['proposed_owners'],
            source_fact_candidates=source_fact_candidates(file, site['span']),
            source_context_kinds=source_context_kinds(file, site['span']),
            compiled_occurrences=[dict(symbol=symbol, branch_index=index)
                                  for symbol, index in site['compiled_occurrences']],
            llvm_file_records=site['llvm_file_records'],
            compiled_occurrence_count=len(site['compiled_occurrences']),
            status='outside selected S03 review paths; release owner is not excluded or accepted'))

    source_site_rows = (candidate_sites + out_of_s03_scope_candidate_sites +
                        shared_source_sites_pending_owner_review +
                        unresolved_selected_source_sites)
    if len(source_site_rows) != sum(site['path'] in relevant_paths for site in inventory['sites']):
        raise ValueError('selected S03 release source-site disposition partition differs')

    report = dict(
        schema='technitiumdns-rs.s03-current-release-scope-map.v5',
        source_commit=source_commit,
        binary_sha256=build['binary_sha256'],
        profile_sha256=expected_profile,
        inventory_path=inventory_path.relative_to(ROOT).as_posix(),
        inventory_sha256=hashlib.sha256(inventory_bytes).hexdigest(),
        legacy_map_path=LEGACY_MAP.relative_to(ROOT).as_posix(),
        legacy_map_sha256=LEGACY_MAP_SHA256,
        legacy_source_commit=legacy['release_source_commit'],
        legacy_crate_tree=legacy['crate_tree'],
        mapper_sha256=sha(Path(__file__)),
        configuration=build['configuration'],
        measurement_status='startup inventory only; no per-case measurements or pair credit',
        source_classification_status='open; file, function and shared-source ownership proposals need independent review',
        review_status='pending independent source, scope, relocation and occurrence review',
        scopes=scope_reports,
        function_owner_proposals=function_owner_proposals,
        unresolved_function_owners=unresolved_function_owners,
        proposed_source_files=[dict(path=path, proposed_scopes=sorted(scopes),
                                    proposed_owners=inventory['files'][path]['proposed_owners'],
                                    source_sha256=inventory['files'][path]['source_sha256'],
                                    compiled_source_spans=sum(site['path'] == path for site in inventory['sites']),
                                    source_review_facts=sum(fact['kind'] in SOURCE_REVIEW_KINDS
                                                            for fact in inventory['files'][path]['source_facts']),
                                    status='file-level proposal only; decision classification pending')
                              for path, scopes in sorted(proposed_file_scopes.items())],
        relevant_source_files=[dict(
            path=path, source_sha256=inventory['files'][path]['source_sha256'],
            owner_proposals=inventory['files'][path]['proposed_owners'],
            selection_basis=sorted(source_selection_basis[path]),
            compiled_source_spans=sum(site['path'] == path for site in inventory['sites']),
            source_review_facts=sum(fact['kind'] in SOURCE_REVIEW_KINDS
                                    for fact in inventory['files'][path]['source_facts']),
            source_decision_facts=sum(fact['kind'] in DECISION_KINDS
                                      for fact in inventory['files'][path]['source_facts']))
                                  for path in sorted(relevant_paths)],
        shared_s03_s05_sources=[dict(path=path, source_sha256=file['source_sha256'],
                                     compiled_source_spans=sum(site['path'] == path for site in inventory['sites']),
                                     source_review_facts=sum(fact['kind'] in SOURCE_REVIEW_KINDS
                                                             for fact in file['source_facts']),
                                     source_decision_facts=sum(fact['kind'] in DECISION_KINDS
                                                               for fact in file['source_facts']),
                                     status='shared S03/S05 owner proposal; scope assignment remains open')
                                for path, file in sorted(inventory['files'].items())
                                if 'shared-S03-S05' in file['proposed_owners']],
        candidate_sites=candidate_sites,
        source_site_crosswalk=crosswalk_summary(
            source_site_rows),
        release_source_site_crosswalk=crosswalk_summary(
            source_site_rows + outside_s03_review_path_sites),
        other_scope_function_dispositions=other_scope_function_dispositions,
        out_of_s03_scope_candidate_sites=out_of_s03_scope_candidate_sites,
        shared_source_sites_pending_owner_review=shared_source_sites_pending_owner_review,
        unresolved_selected_source_sites=unresolved_selected_source_sites,
        outside_s03_review_path_sites=outside_s03_review_path_sites,
        release_source_site_totals=dict(
            inventory_compiled_source_spans=len(inventory['sites']),
            selected_s03_review_paths=len(relevant_paths),
            selected_s03_review_source_sites=len(source_site_rows),
            outside_selected_s03_review_path_sites=len(outside_s03_review_path_sites),
            s03_scope_candidate_sites=len(candidate_sites),
            other_slice_candidate_sites=len(out_of_s03_scope_candidate_sites),
            shared_source_sites_pending_owner_review=len(shared_source_sites_pending_owner_review),
            unresolved_selected_source_sites=len(unresolved_selected_source_sites)),
        compiled_function_linkage=compiled_function_linkage,
        candidate_site_memberships=sum(len(scopes) for scopes in site_memberships.values()),
        unique_candidate_source_spans=len(candidate_sites),
        unmapped_release_sites_in_candidate_files=[],
        unresolved_selectors=unresolved_selectors,
        candidate_relocations=relocations,
        transport_functions_without_current_function_anchor=transport_unmapped,
        release_critical_denominator=None,
        release_coverage_percent=None,
        accepted_pair_credit=0,
        status='current release candidate map; critical classification and full coverage remain open',
    )
    validate(report)
    return report


def validate(report):
    if report['schema'] != 'technitiumdns-rs.s03-current-release-scope-map.v5':
        raise ValueError('current S03 release map schema differs')
    if tuple(report['scopes']) != SCOPES:
        raise ValueError('current S03 release map scope set or order differs')
    if report['release_critical_denominator'] is not None or report['release_coverage_percent'] is not None:
        raise ValueError('unreviewed map cannot publish a denominator or coverage percentage')
    if report['accepted_pair_credit'] != 0:
        raise ValueError('current S03 release map cannot grant pair credit')
    if report['review_status'] != 'pending independent source, scope, relocation and occurrence review':
        raise ValueError('current S03 release map review status differs')
    if report['source_classification_status'] != (
            'open; file, function and shared-source ownership proposals need independent review'):
        raise ValueError('current S03 release map source classification status differs')
    if report['measurement_status'] != 'startup inventory only; no per-case measurements or pair credit':
        raise ValueError('current S03 release map measurement status differs')
    if report['status'] != 'current release candidate map; critical classification and full coverage remain open':
        raise ValueError('current S03 release map status differs')
    seen = set()
    branch_keys = set()
    candidate_symbols = set()
    for site in report['candidate_sites']:
        key = site['path'], tuple(site['span'])
        if (key in seen or not site['scopes'] or
                not site['compiled_occurrences'] and not site['named_folded_records']):
            raise ValueError('current S03 release map contains duplicate or empty site')
        seen.add(key)
        if any(scope not in SCOPES for scope in site['scopes']):
            raise ValueError('current S03 release map contains an unknown scope')
        if set(site['scope_basis']) != set(site['scopes']):
            raise ValueError('current S03 release map scope basis differs')
        if any(not basis or not set(basis) <= {
                'current inventory file-owner proposal', 'legacy function anchor relocated by name',
                'current function ownership proposal', 'shared current function ownership proposal'}
               for basis in site['scope_basis'].values()):
            raise ValueError('current S03 release map scope basis is unsupported')
        validate_site_source_facts(site)
        if site['unresolved_file_records']:
            raise ValueError('current S03 release map has unresolved LLVM file records')
        for occurrence in site['compiled_occurrences']:
            key = occurrence['symbol'], occurrence['branch_index']
            if (not re.fullmatch(r'_R[A-Za-z0-9_]+', occurrence['symbol']) or
                    type(occurrence['branch_index']) is not int or occurrence['branch_index'] < 0 or
                    key in branch_keys):
                raise ValueError('current S03 release map compiled occurrence identity differs')
            branch_keys.add(key)
            candidate_symbols.add(occurrence['symbol'])
    unmapped_keys = set()
    for site in report['unmapped_release_sites_in_candidate_files']:
        key = site['path'], tuple(site['span'])
        if key in seen or key in unmapped_keys:
            raise ValueError('current S03 release map mapped/unmapped source-site partition differs')
        unmapped_keys.add(key)
        if site['compiled_occurrence_count'] != len(site['compiled_occurrences']):
            raise ValueError('current S03 unmapped source-site inventory differs')
        validate_site_source_facts(site)
    outside_rows = report['outside_s03_review_path_sites']
    source_site_rows = (report['candidate_sites'] + report['out_of_s03_scope_candidate_sites'] +
                        report['shared_source_sites_pending_owner_review'] +
                        report['unresolved_selected_source_sites'])
    for site in source_site_rows + outside_rows:
        validate_site_source_facts(site)
    source_site_keys = [(site['path'], tuple(site['span'])) for site in source_site_rows]
    if (len(source_site_keys) != len(set(source_site_keys)) or
            report['source_site_crosswalk'] != crosswalk_summary(source_site_rows) or
            report['release_source_site_crosswalk'] != crosswalk_summary(source_site_rows + outside_rows)):
        raise ValueError('current S03 release map source-site crosswalk totals differ')
    relevant_paths = {row['path'] for row in report['relevant_source_files']}
    if len(relevant_paths) != len(report['relevant_source_files']):
        raise ValueError('current S03 relevant source file ledger contains duplicate paths')
    if any(not row['selection_basis'] or not row['source_sha256']
           for row in report['relevant_source_files']):
        raise ValueError('current S03 relevant source file lacks source identity or selection basis')
    if any(site['path'] not in relevant_paths for site in source_site_rows):
        raise ValueError('current S03 source-site row belongs to an unselected source path')
    outside_keys = [(site['path'], tuple(site['span'])) for site in outside_rows]
    if (len(outside_keys) != len(set(outside_keys)) or
            any(site['path'] in relevant_paths for site in outside_rows) or
            set(source_site_keys) & set(outside_keys)):
        raise ValueError('current S03 outside-path source-site ledger differs')
    totals = report['release_source_site_totals']
    if (totals['inventory_compiled_source_spans'] != len(source_site_rows) + len(outside_rows) or
            totals['selected_s03_review_paths'] != len(relevant_paths) or
            totals['selected_s03_review_source_sites'] != len(source_site_rows) or
            totals['outside_selected_s03_review_path_sites'] != len(outside_rows) or
            totals['s03_scope_candidate_sites'] != len(report['candidate_sites']) or
            totals['other_slice_candidate_sites'] != len(report['out_of_s03_scope_candidate_sites']) or
            totals['shared_source_sites_pending_owner_review'] !=
            len(report['shared_source_sites_pending_owner_review']) or
            totals['unresolved_selected_source_sites'] != len(report['unresolved_selected_source_sites'])):
        raise ValueError('current S03 release source-site disposition totals differ')
    if report['release_source_site_crosswalk']['compiled_source_spans'] != totals[
            'inventory_compiled_source_spans']:
        raise ValueError('current S03 all-release source-site crosswalk does not cover the inventory')
    if report['unmapped_release_sites_in_candidate_files']:
        raise ValueError('current S03 release map left source sites without a visible disposition')
    if any(site['status'] !=
           'shared S03/S05 source site; function ownership requires review' or
           'shared-S03-S05' not in site['owner_proposals']
           for site in report['shared_source_sites_pending_owner_review']):
        raise ValueError('current S03 shared-file source disposition differs')
    if any(site['status'] != 'selected S03 source site; function ownership requires review'
           for site in report['unresolved_selected_source_sites']):
        raise ValueError('current S03 unresolved selected-source disposition differs')
    if any(site['status'] !=
           'outside selected S03 review paths; release owner is not excluded or accepted'
           for site in outside_rows):
        raise ValueError('current S03 outside-path source disposition differs')
    if set(report['compiled_function_linkage']) != candidate_symbols:
        raise ValueError('current S03 release map function linkage set differs')
    for symbol, row in report['compiled_function_linkage'].items():
        if (not re.fullmatch(r'_R[A-Za-z0-9_]+', symbol) or
                row['measurement_status'] not in ('startup only; no isolated behavior or independence credit',
                                                   'no linked counter record; not measured zero or excluded') or
                not row['linked']['mappings']):
            raise ValueError('current S03 release map counter linkage status differs')
    expected_owner_keys = {(scope, path, name) for scope, path, name, _ in CURRENT_FUNCTION_OWNERS}
    expected_shared_keys = {(scope, path, name)
                            for path, name, scopes, _, _ in SHARED_FUNCTION_OWNERS
                            for scope in scopes}
    actual_owner_keys = {(row['scope'], row['path'], row['function'])
                         for row in report['function_owner_proposals']
                         if row['proposal_class'] == 'single-owner candidate'}
    actual_shared_keys = {(row['scope'], row['path'], row['function'])
                          for row in report['function_owner_proposals']
                          if row['proposal_class'] == 'shared-owner candidate'}
    if (actual_owner_keys != expected_owner_keys or actual_shared_keys != expected_shared_keys or
            len(actual_owner_keys) + len(actual_shared_keys) != len(report['function_owner_proposals'])):
        raise ValueError('current S03 function owner proposal ledger differs')
    for row in report['function_owner_proposals']:
        body_count = len(row['current_bodies'])
        expected_match_status = ('no current source function match' if body_count == 0 else
                                 'ambiguous duplicate source function name' if body_count > 1 else
                                 'unique current source function match')
        if row['proposal_class'] == 'single-owner candidate':
            expected_ownership_status = 'candidate scope; independent source and scope review pending'
            expected_basis = 'current function ownership proposal'
            expected_other_scopes = []
        else:
            expected_ownership_status = 'shared scope candidate; independent primary-owner review pending'
            expected_basis = 'shared current function ownership proposal'
            expected_other_scopes = next(
                list(other_scopes) for path, name, scopes, other_scopes, _ in SHARED_FUNCTION_OWNERS
                if row['path'] == path and row['function'] == name and row['scope'] in scopes)
        if (row['scope'] not in SCOPES or not row['reason'] or
                row['match_status'] != expected_match_status or
                row['ownership_status'] != expected_ownership_status or
                row['other_scope_proposals'] != expected_other_scopes or
                row['included_in_scope_mapping'] != bool(body_count)):
            raise ValueError('current S03 function owner proposal disposition differs')
        if row['included_in_scope_mapping']:
            for body in row['current_bodies']:
                if any(site['path'] == row['path'] and row['scope'] in site['scopes'] and
                       expected_basis not in site['scope_basis'][row['scope']] and
                       contains(body['body_span'], site['span'])
                       for site in report['candidate_sites']):
                    raise ValueError('current S03 owner body has a site without proposal basis')
                if any(site['path'] == row['path'] and contains(body['body_span'], site['span'])
                       for site in (report['shared_source_sites_pending_owner_review'] +
                                    report['unresolved_selected_source_sites'])):
                    raise ValueError('current S03 owner body has an unmapped compiled site')
    expected_unresolved_keys = {(path, name) for path, name, _, _, _ in SHARED_FUNCTION_OWNERS}
    actual_unresolved_keys = {(row['path'], row['function'])
                              for row in report['unresolved_function_owners']}
    if actual_unresolved_keys != expected_unresolved_keys or len(actual_unresolved_keys) != len(
            report['unresolved_function_owners']):
        raise ValueError('current S03 unresolved function owner ledger differs')
    for row in report['unresolved_function_owners']:
        expected = next((scopes, other_scopes) for path, name, scopes, other_scopes, _ in
                        SHARED_FUNCTION_OWNERS if row['path'] == path and row['function'] == name)
        if (not row['reason'] or row['proposed_s03_scopes'] != list(expected[0]) or
                row['other_scope_proposals'] != list(expected[1]) or
                row['ownership_status'] !=
                'shared scope candidates retained; primary owner review pending' or
                row['match_status'] not in ('no current source function match',
                                            'ambiguous duplicate source function name',
                                            'unique current source function match')):
            raise ValueError('current S03 unresolved function owner disposition differs')
        for body in row['current_bodies']:
            for scope in row['proposed_s03_scopes']:
                if any(site['path'] == row['path'] and scope in site['scopes'] and
                       'shared current function ownership proposal' not in site['scope_basis'][scope] and
                       contains(body['body_span'], site['span'])
                       for site in report['candidate_sites']):
                    raise ValueError('shared function candidate site is missing its open ownership basis')
            if any(site['path'] == row['path'] and contains(body['body_span'], site['span'])
                   for site in (report['shared_source_sites_pending_owner_review'] +
                                report['unresolved_selected_source_sites'])):
                raise ValueError('shared function candidate body has an unmapped compiled site')
    configured_other_scope_owners = {
        (path, name): (scopes, reason)
        for path, names, scopes, reason in OTHER_SCOPE_FUNCTION_DISPOSITIONS
        for name in names
    }
    expected_other_keys = {(path, name) for path, names, _, _ in OTHER_SCOPE_FUNCTION_DISPOSITIONS
                           for name in names}
    actual_other_keys = {(row['path'], row['function'])
                         for row in report['other_scope_function_dispositions']}
    if actual_other_keys != expected_other_keys or len(actual_other_keys) != len(
            report['other_scope_function_dispositions']):
        raise ValueError('current S03 non-S03 function disposition ledger differs')
    for row in report['other_scope_function_dispositions']:
        configured_scopes, configured_reason = configured_other_scope_owners.get(
            (row['path'], row['function']), ((), ''))
        if (not configured_scopes or set(configured_scopes) & set(SCOPES) or
                row['candidate_scopes'] != list(configured_scopes) or row['reason'] != configured_reason or
                row['status'] != 'candidate non-S03 scope; independent source and owner review pending' or
                row['match_status'] not in ('unique current source function match',
                                            'ambiguous duplicate source function name',
                                            'no current source function match')):
            raise ValueError('current S03 non-S03 function disposition status differs')
    for site in report['out_of_s03_scope_candidate_sites']:
        configured = configured_other_scope_owners.get((site['path'], site['enclosing_function']))
        if (configured is None or list(configured[0]) != site['candidate_scopes'] or
                configured[1] != site['disposition_reason'] or
                site['status'] !=
                'candidate non-S03 scope; independent source and owner review pending'):
            raise ValueError('current S03 non-S03 source-site disposition differs')
    for scope, row in report['scopes'].items():
        if row['legacy_function_anchors'] != len(row['function_anchors']):
            raise ValueError(f'{scope} legacy function anchor ledger differs')
        scope_symbols = {occurrence['symbol'] for site in report['candidate_sites'] if scope in site['scopes']
                         for occurrence in site['compiled_occurrences']}
        if (row['unique_compiled_symbols'] != len(scope_symbols) or
                row['ambiguous_mapping_symbols'] != sum(
                    len(report['compiled_function_linkage'][symbol]['linked']['mappings']) != 1
                    for symbol in scope_symbols) or
                row['counterless_symbols'] != sum(
                    not report['compiled_function_linkage'][symbol]['linked']['counter_records']
                    for symbol in scope_symbols)):
            raise ValueError(f'{scope} compiled function linkage totals differ')
        proposed_files = [file for file in report['proposed_source_files'] if scope in file['proposed_scopes']]
        proposed_spans = sum(scope in site['scopes'] and
                             'current inventory file-owner proposal' in site['scope_basis'][scope]
                             for site in report['candidate_sites'])
        if (row['proposed_whole_file_sources'] != len(proposed_files) or
                row['proposed_whole_file_compiled_spans'] != proposed_spans):
            raise ValueError(f'{scope} file-owner proposal totals differ')
    if any(file['status'] != 'file-level proposal only; decision classification pending'
           for file in report['proposed_source_files']):
        raise ValueError('current S03 file-owner proposal claims review')
    if any(file['status'] != 'shared S03/S05 owner proposal; scope assignment remains open'
           for file in report['shared_s03_s05_sources']):
        raise ValueError('current S03/S05 shared-source disposition differs')
    if report['candidate_site_memberships'] != sum(len(site['scopes']) for site in report['candidate_sites']):
        raise ValueError('current S03 release map scope membership total differs')


def controls(report):
    count = 0
    for path, value in (
        ('release_critical_denominator', 0),
        ('release_coverage_percent', 100),
        ('accepted_pair_credit', 1),
        ('review_status', 'approved'),
        ('source_classification_status', 'complete'),
    ):
        altered = deepcopy(report)
        altered[path] = value
        try:
            validate(altered)
        except ValueError:
            count += 1
        else:
            raise ValueError(f'current S03 release map control accepted {path}')
    altered = deepcopy(report)
    altered['candidate_sites'][0]['scopes'].append('S03-UNKNOWN')
    try:
        validate(altered)
    except ValueError:
        count += 1
    else:
        raise ValueError('current S03 release map control accepted an unknown scope field')
    altered = deepcopy(report)
    first_scope = altered['candidate_sites'][0]['scopes'][0]
    altered['candidate_sites'][0]['scope_basis'][first_scope].append('accepted critical classification')
    try:
        validate(altered)
    except ValueError:
        count += 1
    else:
        raise ValueError('current S03 release map control accepted an unsupported scope basis')
    altered = deepcopy(report)
    altered['unresolved_function_owners'][0]['ownership_status'] = 'accepted S03 ownership'
    try:
        validate(altered)
    except ValueError:
        count += 1
    else:
        raise ValueError('current S03 release map control accepted unresolved shared ownership')
    altered = deepcopy(report)
    altered['function_owner_proposals'][0]['ownership_status'] = 'accepted S03 ownership'
    try:
        validate(altered)
    except ValueError:
        count += 1
    else:
        raise ValueError('current S03 release map control accepted an unreviewed owner proposal')
    altered = deepcopy(report)
    altered['function_owner_proposals'][0]['match_status'] = 'no current source function match'
    try:
        validate(altered)
    except ValueError:
        count += 1
    else:
        raise ValueError('current S03 release map control accepted a false function match status')
    altered = deepcopy(report)
    shared = next(row for row in altered['function_owner_proposals']
                  if row['proposal_class'] == 'shared-owner candidate')
    shared['ownership_status'] = 'accepted S03 ownership'
    try:
        validate(altered)
    except ValueError:
        count += 1
    else:
        raise ValueError('current S03 release map control accepted unresolved shared ownership')
    altered = deepcopy(report)
    altered['candidate_sites'][0]['source_fact_candidates'].clear()
    try:
        validate(altered)
    except ValueError:
        count += 1
    else:
        raise ValueError('current S03 release map control accepted a missing source-site crosswalk')
    altered = deepcopy(report)
    altered['candidate_sites'][0].pop('source_context_kinds')
    try:
        validate(altered)
    except (KeyError, ValueError):
        count += 1
    else:
        raise ValueError('current S03 release map control accepted a missing source context summary')
    altered = deepcopy(report)
    altered['release_source_site_totals']['inventory_compiled_source_spans'] += 1
    try:
        validate(altered)
    except ValueError:
        count += 1
    else:
        raise ValueError('current S03 release map control accepted a false release-wide source-site total')
    altered = deepcopy(report)
    altered['outside_s03_review_path_sites'].pop()
    try:
        validate(altered)
    except ValueError:
        count += 1
    else:
        raise ValueError('current S03 release map control accepted an incomplete release-site partition')
    altered = deepcopy(report)
    altered['shared_source_sites_pending_owner_review'][0]['status'] = 'accepted S03 ownership'
    try:
        validate(altered)
    except ValueError:
        count += 1
    else:
        raise ValueError('current S03 release map control accepted an unresolved shared source site')
    return count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--profile', type=Path, required=True)
    parser.add_argument('--inventory', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--verify', action='store_true')
    parser.add_argument('--controls', action='store_true')
    args = parser.parse_args()
    result = collect(args.binary, args.profile, args.inventory)
    encoded = json.dumps(result, indent=2) + '\n'
    if args.verify:
        if args.output.read_text() != encoded:
            raise ValueError('current S03 release map replay differs')
    else:
        args.output.write_text(encoded)
    count = controls(result) if args.controls else 0
    print(json.dumps(dict(scopes={scope: dict(compiled_source_spans=row['compiled_source_spans'],
                                               compiled_occurrences=row['compiled_occurrences'],
                                               source_decision_facts=row['source_decision_facts'],
                                               current_function_bodies=row['current_function_bodies'],
                                               ambiguous_function_names=row['ambiguous_function_names'])
                                  for scope, row in result['scopes'].items()},
                          unique_candidate_source_spans=result['unique_candidate_source_spans'],
                          candidate_site_memberships=result['candidate_site_memberships'],
                          proposed_source_files=len(result['proposed_source_files']),
                          shared_s03_s05_sources=len(result['shared_s03_s05_sources']),
                          single_scope_function_owner_proposals=sum(
                              row['proposal_class'] == 'single-owner candidate'
                              for row in result['function_owner_proposals']),
                          shared_function_owner_memberships=sum(
                              row['proposal_class'] == 'shared-owner candidate'
                              for row in result['function_owner_proposals']),
                          shared_functions_with_open_primary_owner=len(
                              result['unresolved_function_owners']),
                          unresolved_selectors=len(result['unresolved_selectors']),
                          candidate_relocations=len(result['candidate_relocations']),
                          transport_files_with_functions_without_current_anchor=len(
                              result['transport_functions_without_current_function_anchor']),
                          unmapped_release_sites_in_candidate_files=len(
                              result['unmapped_release_sites_in_candidate_files']),
                          shared_source_sites_pending_owner_review=len(
                              result['shared_source_sites_pending_owner_review']),
                          unresolved_selected_source_sites=len(
                              result['unresolved_selected_source_sites']),
                          outside_selected_s03_review_path_sites=len(
                              result['outside_s03_review_path_sites']),
                          release_source_site_totals=result['release_source_site_totals'],
                          release_source_site_crosswalk=result['release_source_site_crosswalk'],
                          source_site_crosswalk=result['source_site_crosswalk'],
                          compiled_symbols=len(result['compiled_function_linkage']),
                          counterless_symbols=sum(not row['linked']['counter_records']
                                                  for row in result['compiled_function_linkage'].values()),
                          accepted_pair_credit=result['accepted_pair_credit'],
                          release_critical_denominator=result['release_critical_denominator'],
                          release_coverage_percent=result['release_coverage_percent'],
                          rejection_controls=count), indent=2))


if __name__ == '__main__':
    main()
