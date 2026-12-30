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
    'loop', 'break', 'negation', 'closure', 'async_block',
    'unparsed_expression', 'unparsed_item',
}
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
)
UNRESOLVED_FUNCTION_OWNERS = (
    ('S03-EGRESS', 'crates/tdns-resolver/src/lib.rs', 'resolve_inner',
     'Shared resolver implementation; S03/S05 ownership has not been resolved.'),
    ('S03-EGRESS', 'crates/tdns-resolver/src/lib.rs', 'resolve_shared',
     'Shared concurrent resolver path; S03/S05 ownership has not been resolved.'),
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
    proposed_file_scopes = defaultdict(set)
    for path, file in inventory['files'].items():
        for owner in file['proposed_owners']:
            scope = PROPOSED_OWNER_TO_SCOPE.get(owner)
            if scope:
                proposed_file_scopes[path].add(scope)
                relevant_paths.add(path)

    relocations = []
    candidate_functions = defaultdict(dict)
    legacy_candidate_functions = defaultdict(dict)
    unresolved_selectors = []
    selector_resolutions = defaultdict(list)
    for scope in SCOPES:
        for path, names in sorted(selected[scope].items()):
            relevant_paths.add(path)
            for name in sorted(names):
                candidate_path, candidate_name = path, name
                relocation = RELOCATIONS.get((path, name))
                if relocation:
                    candidate_path, candidate_name, reason = relocation
                    relevant_paths.add(candidate_path)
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
    function_owner_proposals = []
    for scope, path, name, reason in CURRENT_FUNCTION_OWNERS:
        if scope not in SCOPES or not reason.strip():
            raise ValueError(f'invalid current function ownership proposal: {scope} {path} {name}')
        relevant_paths.add(path)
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
    for scope, path, name, reason in UNRESOLVED_FUNCTION_OWNERS:
        if scope not in SCOPES or not reason.strip():
            raise ValueError(f'invalid unresolved function ownership record: {scope} {path} {name}')
        relevant_paths.add(path)
        file = inventory['files'].get(path)
        matches = [] if file is None else [fact for fact in facts_by_function(file)
                                            if fact['detail']['name'] == name]
        unresolved_function_owners.append(dict(
            proposed_scope=scope, path=path, function=name, reason=reason,
            current_source_sha256=None if file is None else file['source_sha256'],
            current_bodies=[dict(body_span=body['location']['span'],
                                 signature_span=body['detail']['signature']['span'])
                            for body in matches],
            match_status=('no current source function match' if not matches else
                          'ambiguous duplicate source function name' if len(matches) > 1 else
                          'source function matched'),
            ownership_status='shared S03/S05; excluded from scope mapping until reviewed'))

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
                                                       llvm_file_records=site['llvm_file_records'],
                                                       compiled_occurrence_count=len(site['compiled_occurrences'])))

    report = dict(
        schema='technitiumdns-rs.s03-current-release-scope-map.v2',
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
        source_classification_status='open; file and function ownership proposals need independent review',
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
        compiled_function_linkage=compiled_function_linkage,
        candidate_site_memberships=sum(len(scopes) for scopes in site_memberships.values()),
        unique_candidate_source_spans=len(candidate_sites),
        unmapped_release_sites_in_candidate_files=unmapped_candidate_source,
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
    if report['schema'] != 'technitiumdns-rs.s03-current-release-scope-map.v2':
        raise ValueError('current S03 release map schema differs')
    if tuple(report['scopes']) != SCOPES:
        raise ValueError('current S03 release map scope set or order differs')
    if report['release_critical_denominator'] is not None or report['release_coverage_percent'] is not None:
        raise ValueError('unreviewed map cannot publish a denominator or coverage percentage')
    if report['accepted_pair_credit'] != 0:
        raise ValueError('current S03 release map cannot grant pair credit')
    if report['review_status'] != 'pending independent source, scope, relocation and occurrence review':
        raise ValueError('current S03 release map review status differs')
    if report['source_classification_status'] != 'open; file and function ownership proposals need independent review':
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
                'current function ownership proposal'}
               for basis in site['scope_basis'].values()):
            raise ValueError('current S03 release map scope basis is unsupported')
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
    if set(report['compiled_function_linkage']) != candidate_symbols:
        raise ValueError('current S03 release map function linkage set differs')
    for symbol, row in report['compiled_function_linkage'].items():
        if (not re.fullmatch(r'_R[A-Za-z0-9_]+', symbol) or
                row['measurement_status'] not in ('startup only; no isolated behavior or independence credit',
                                                   'no linked counter record; not measured zero or excluded') or
                not row['linked']['mappings']):
            raise ValueError('current S03 release map counter linkage status differs')
    expected_owner_keys = {(scope, path, name) for scope, path, name, _ in CURRENT_FUNCTION_OWNERS}
    actual_owner_keys = {(row['scope'], row['path'], row['function'])
                         for row in report['function_owner_proposals']}
    if actual_owner_keys != expected_owner_keys or len(actual_owner_keys) != len(
            report['function_owner_proposals']):
        raise ValueError('current S03 function owner proposal ledger differs')
    for row in report['function_owner_proposals']:
        body_count = len(row['current_bodies'])
        expected_match_status = ('no current source function match' if body_count == 0 else
                                 'ambiguous duplicate source function name' if body_count > 1 else
                                 'unique current source function match')
        if (row['scope'] not in SCOPES or not row['reason'] or
                row['match_status'] != expected_match_status or
                row['ownership_status'] !=
                'candidate scope; independent source and scope review pending' or
                row['included_in_scope_mapping'] != bool(body_count)):
            raise ValueError('current S03 function owner proposal disposition differs')
        if row['included_in_scope_mapping']:
            for body in row['current_bodies']:
                if any(site['path'] == row['path'] and row['scope'] in site['scopes'] and
                       'current function ownership proposal' not in site['scope_basis'][row['scope']] and
                       contains(body['body_span'], site['span'])
                       for site in report['candidate_sites']):
                    raise ValueError('current S03 owner body has a site without proposal basis')
                if any(site['path'] == row['path'] and contains(body['body_span'], site['span'])
                       for site in report['unmapped_release_sites_in_candidate_files']):
                    raise ValueError('current S03 owner body has an unmapped compiled site')
    expected_unresolved_keys = {(scope, path, name) for scope, path, name, _ in UNRESOLVED_FUNCTION_OWNERS}
    actual_unresolved_keys = {(row['proposed_scope'], row['path'], row['function'])
                              for row in report['unresolved_function_owners']}
    if actual_unresolved_keys != expected_unresolved_keys or len(actual_unresolved_keys) != len(
            report['unresolved_function_owners']):
        raise ValueError('current S03 unresolved function owner ledger differs')
    for row in report['unresolved_function_owners']:
        if (row['proposed_scope'] not in SCOPES or not row['reason'] or
                row['ownership_status'] !=
                'shared S03/S05; excluded from scope mapping until reviewed' or
                row['match_status'] not in ('no current source function match',
                                            'ambiguous duplicate source function name',
                                            'source function matched')):
            raise ValueError('current S03 unresolved function owner disposition differs')
        for body in row['current_bodies']:
            if any(site['path'] == row['path'] and
                   row['proposed_scope'] in site['scope_basis'] and
                   'current function ownership proposal' in site['scope_basis'][row['proposed_scope']] and
                   contains(body['body_span'], site['span'])
                   for site in report['candidate_sites']):
                raise ValueError('unresolved shared function received candidate ownership credit')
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
                          unresolved_selectors=len(result['unresolved_selectors']),
                          candidate_relocations=len(result['candidate_relocations']),
                          transport_files_with_functions_without_current_anchor=len(
                              result['transport_functions_without_current_function_anchor']),
                          unmapped_release_sites_in_candidate_files=len(
                              result['unmapped_release_sites_in_candidate_files']),
                          compiled_symbols=len(result['compiled_function_linkage']),
                          counterless_symbols=sum(not row['linked']['counter_records']
                                                  for row in result['compiled_function_linkage'].values()),
                          accepted_pair_credit=result['accepted_pair_credit'],
                          release_critical_denominator=result['release_critical_denominator'],
                          release_coverage_percent=result['release_coverage_percent'],
                          rejection_controls=count), indent=2))


if __name__ == '__main__':
    main()
