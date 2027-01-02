"""Integrity checks for the reviewed, offline evidence sets."""
import gzip
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

from compare_policy_lists import require
from verify_policy_decisions import verify_policy_decisions
from archived_s03_fixture import archived_root
from verify_feed_decisions import validate as validate_feed_decisions, validate_current as validate_current_feed
from compare_resolver_validation import same_record
from compare_transport import EXPECTED as TRANSPORT_EXCHANGES
from verify_doq_qualification import DECISION_FILES, verify as verify_doq_qualification
from verify_s03_followup import CHECKSUMS as S03_CHECKSUMS, TOP_LEVEL as S03_FOLLOWUP, verify as verify_s03_followup


ARCHIVED_S05_RUNTIME = '23bea8491506a89e0a2f135f2fae78118318fb2b'
ARCHIVED_STALE_REFERRAL_REPLAY = '48bbec43efb606c7927a1295417c72f0898d4ff9'
ARCHIVED_SIGNED_DOH = '32ebddce9b707354c0ad2e0b26066ac4e6278a1e'


def verify_s00(folder):
    # The accepted set has 27 entries. Check its identity before following any filenames.
    data = (folder / 'sha256.json').read_bytes()
    require(hashlib.sha256(data).hexdigest() == '52a6455266b19b84e60631fde4d2010ac9154d839f13fc9c786fb0301df9e979',
            'S00 digest index changed. Review the complete archive before replacing the pin.')
    for name, expected in json.loads(data).items():
        require(hashlib.sha256((folder / name).read_bytes()).hexdigest() == expected,
                f'S00 evidence digest mismatch: {name}')


def verify_group(root, paths, expected, label):
    """Hash the ordered sha256sum lines, including repository-relative filenames."""
    digest = hashlib.sha256()
    for path in paths:
        checksum = hashlib.sha256(path.read_bytes()).hexdigest()
        digest.update(f'{checksum}  {path.relative_to(root).as_posix()}\n'.encode())
    require(digest.hexdigest() == expected, f'{label} changed. Review the evidence before updating its digest.')


def case_ids(prefix, count):
    return [f'{prefix}-{i:03}' for i in range(1, count + 1)]


def check_decision(record, cases, pair_count, label):
    observations = record['observations']
    require([row.get('case', row.get('id')) for row in observations] == cases
            and len({row['evaluation'] for row in observations}) == len(cases)
            and len(record['pairs']) == pair_count, f'{label}: decision cases or pairs differ')


def check_transport(name, record):
    if name.startswith('egress-'):
        runs = record['runs'] if name == 'egress-paired' else [record]
        require(len(runs) == (2 if name == 'egress-paired' else 1), f'{name}: missing egress run')
        for run in runs:
            require(run['cases'] == case_ids('S03-EGRESS', 2), f'{name}: wrong egress cases')
            if name == 'egress-comparison':
                require(run['observed_queries'] == 34 and run['accepted_connections'] == 20,
                        'S03 egress counts differ')
            else:
                require(run['matching_queries'] == 34 and run['matching_fresh_bind_failures'] == 6
                        and run['connections_per_backend'] == {'rust': 20, 'reference': 20},
                        f'{name}: paired egress counts differ')
    elif name.startswith('transport-interop'):
        exchanges = [(r['transport'], r['operation'], r['dns_id']) for r in record['exchanges']]
        require(exchanges == list(TRANSPORT_EXCHANGES) and record['matching_exchanges'] == len(exchanges)
                and [r['case'] for r in record['proxy_exchanges']] == list(range(501, 509)),
                f'{name}: encrypted DNS or PROXY exchanges differ')
    elif name == 'udp-budget-comparison':
        require(record['cases'] == case_ids('S03-UDP', 2)
                and record['matched_trials'] == record['exact_udp_responses'] == record['exact_tcp_responses'] == 18
                and [r['id'] for r in record['trials']] == list(range(1, 19))
                and len(record['service_cases']) == 8 and len(record['soa_cases']) == 3,
                'S03 UDP boundary cases or counts differ')
    elif name == 'recursion-decisions':
        require(record['raw_profile_count'] == 4 and [r['case'] for r in record['cases']] == case_ids('S03-RECURSE', 4),
                'S03 recursion profile cases differ')
    elif name.startswith(('recursion-', 'udp-')):
        prefix = 'S03-RECURSE' if name.startswith('recursion-') else 'S03-UDP-002-GLUE'
        check_decision(record, case_ids(prefix, 4), 2, name)
    else:
        raise ValueError(f'unreviewed S03 report: {name}')


S03_SUPPLEMENTS = {
    'udp-destination-daemon-current-4689c2e4.json': '29b9481171fab1b68ac9d93c76dd1690b340e7ce459ff4634377ea8dab2e9bd0',
    'udp-destination-daemon-current-3bec03e0.json': '243f7916e7165d589be84c922594ced0426ff7180fedfa0d5682b47c612a1ecd',
    'udp-destination-daemon-current-053a2893.json': '871c9334d6d4f6009029c87cdb0781a3dcfe27c0895eee5636d31d8d3e2ae7a7',
    'udp-destination-daemon-current-a821a036.json': 'd87f1a388be329d7ac70ab9e4d53b562bfe2d9485795246e4d11bcb442668577',
    'udp-destination-daemon-current-561c75f8.json': 'c9b9823bd6c75418ae0db5636b169a3b30947377046792fbaf2962e7b8a3e657',
    'udp-destination-daemon-current-4e0864be.json': '7bf1d0cc6e2c9a4f0afa3b52bf1e034d9a1c7620c9b8d91aacbd37917c6a4397',
    'udp-destination-daemon-current-83de0832.json': '958ce9d07df09a632e95b18ca5cb66de21ddbae25a1ed4490f1140c7860ff313',
    'udp-destination-daemon-current-b142287c.json': 'e72573c1971934a59e812e43295d52e839b8dd6a5e41fa8a376b48401c4935f8',
    'udp-destination-daemon-current-ee75756b.json': '72f86beaa7f3204d079ad84ec7535ceaa358a5d3af9e3fd88bd5c4e3134e4444',
    'udp-destination-daemon-current-e23d4817.json': '0935a40d53486b9524f748c5706b6063cab9457ddfbbd74b6f003086dbf50725',
    'udp-destination-daemon-current-86f043a2.json': '0fba12bd6740f8b521150f1d1c8b123b6b82852bc78e308b9ea878a078d07c8d',
    'udp-destination-daemon-current.json': 'b43ea872512ab121559b8b14541e8ec7841552172ff51df214b7c18595346eea',
    'udp-destination-daemon-current-f9a82a1a.json': 'd6ecfce2f224990f43c7de011b01cbb958a5df5bd6c4055b7a0984b63ef98528',
    'udp-destination-edge-current.json': '00c217c146e9c524d5510fe55807b565b3e2c6efc9023e5f6267e9142dd0d8ae',
    's03-q045-current-source.json': '7ab1930a732c8e0525974774ddfbd63e208a01fd5f87ac2146e0db48b6aec434',
    'canonical-peer-condition-pairs.json': '0e24c203e29b8fe242f52ca8a18770dd111be07c2fd891afc4e10f1096920088',
    'evidence-qualification-validation.json': '40ff0ba79ebbd9fe90efb02bdff9f9856234c306c92875639fab042725e9c4b6',
    'replay-udp-destination-current-15a12ee8.json': '72ee3cfd4b072ac37300f069c8d45a79a8ea6b101f9d444053761effab814728',
    'replay-udp-destination-current-d205ab35.json': '682a64869bf78b4d4fb11ba0330bb091336ca3521c969aa95811181e3ed0a537',
    'replay-udp-destination-current-36b3e5f6.json': '3146a88328fe77c3aac522ba030add221cd98b3efdaa7b33282ec2df9bf35e4a',
}

S03_DESTINATION_REPLAYS = {
    'replay-udp-destination-current-15a12ee8.json': {
        'candidate': '15a12ee8cd2ff5acc39a694356832f034cc0a438',
        'inputs': 'unchanged_inputs',
        'changed': [],
    },
    'replay-udp-destination-current-d205ab35.json': {
        'candidate': 'd205ab3572fb1934048d63325ded5d12efeff8d8',
        'inputs': 'requalification_required',
        'changed': [
            'crates/tdns-resolver/src/pool.rs',
            'crates/tdns-resolver/src/pool/tests.rs',
            'crates/tdnsd/src/dns.rs',
            'crates/tdnsd/src/main.rs',
            'evidence/s03/udp-destination-daemon-current.json',
            'qualification/s03_udp_destination_current_release.py',
        ],
    },
    'replay-udp-destination-current-36b3e5f6.json': {
        'candidate': '36b3e5f6c06bc9b1c8d6e46a877ceaf744281094',
        'inputs': 'unchanged_inputs',
        'changed': [],
    },
}


def read_s03_supplement(root, name, digest):
    data = (root / 'evidence/s03' / name).read_bytes()
    require(hashlib.sha256(data).hexdigest() == digest, f'S03 supplement changed: {name}')
    return json.loads(data)


def check_s03_destination_replay(name, record):
    expected = S03_DESTINATION_REPLAYS[name]
    require(record == {
        'schema': 1,
        'candidate': expected['candidate'],
        'campaigns': [{
            'id': 's03-udp-destination-current-release',
            'inputs': expected['inputs'],
            'result': 'passed',
        }],
        'freshness': {
            'changed': expected['changed'],
            'uncommitted': [],
            'missing_inputs': [],
        },
    }, 'S03 UDP destination replay scope or freshness classification changed')


def check_s03_destination_edge(record, base_record, base_digest):
    """Check the focused release-edge pair record without granting coverage credit."""
    require(record.get('schema') == 'technitiumdns-rs.s03-udp-destination-edge-release.v1'
            and record.get('base_record_sha256') == base_digest
            and record.get('runtime_source_commit') == base_record.get('source_commit')
            and record.get('binary') == base_record.get('binary')
            and record.get('binary_sha256') == base_record.get('binary_sha256'),
            'S03 destination edge release identity differs')
    require(record.get('review_status') == 'independent review pending'
            and 'release_coverage_percent' not in record,
            'S03 destination edge record grants or changes review credit')

    definitions = {
        'D04': (('full', 'short'), ((0, 1), (1, 0))),
        'D07': (('loopback', 'unspecified'), ((0, 1), (1, 0))),
        'D10': (('io-error', 'would-block'), ((0, 1), (1, 0))),
    }
    expected_observations = [
        (site, variant, repetition)
        for repetition in (1, 2)
        for site, (variants, _) in definitions.items()
        for variant in variants
    ]
    observations = record.get('observations')
    require(type(observations) is list and len(observations) == len(expected_observations),
            'S03 destination edge observation set differs')
    by_key = {}
    for row, (site, variant, repetition) in zip(observations, expected_observations, strict=True):
        case = f'S03-UDP-DEST-CURRENT-{site}-{variant.upper()}-R{repetition}'
        require((row.get('site'), row.get('variant'), row.get('repetition'), row.get('case'))
                == (site, variant, repetition, case)
                and row.get('binary_sha256') == record['binary_sha256']
                and row.get('exit_code') == 0,
                f'{case}: destination edge observation identity differs')
        counts = row.get('sites', {}).get(site, {})
        expected = definitions[site][1][definitions[site][0].index(variant)]
        require((counts.get('true_count'), counts.get('false_count')) == expected
                and counts.get('mcdc_records') == 0
                and type(counts.get('compiled_occurrence')) is str,
                f'{case}: source-mapped condition outcome differs')
        by_key[site, variant, repetition] = row

    expected_pairs = []
    for site, (variants, outcomes) in definitions.items():
        for repetition in (1, 2):
            left = by_key[site, variants[0], repetition]
            right = by_key[site, variants[1], repetition]
            left_counts = left['sites'][site]
            right_counts = right['sites'][site]
            require(left_counts['compiled_occurrence'] == right_counts['compiled_occurrence'],
                    f'{site}: destination edge pair crosses compiled occurrences')
            expected_pairs.append({
                'id': f'S03-UDP-DEST-CURRENT.{site}.R{repetition}',
                'site': site,
                'cases': [left['case'], right['case']],
                'variants': list(variants),
                'compiled_occurrence': left_counts['compiled_occurrence'],
                'branch_counts': [
                    [left_counts['true_count'], left_counts['false_count']],
                    [right_counts['true_count'], right_counts['false_count']],
                ],
                'rule': ('unique-cause-compatible/short-circuit-v1' if site == 'D07'
                         else 'unique-cause-compatible/single-condition-v1'),
                'verdict': 'candidate release-profile pair; independent review pending; no MC/DC credit',
            })
    actual_pairs = record.get('pairs')
    require(type(actual_pairs) is list and len(actual_pairs) == len(expected_pairs),
            'S03 destination edge pair count differs')
    for actual, expected in zip(actual_pairs, expected_pairs, strict=True):
        require(all(actual.get(key) == value for key, value in expected.items())
                and type(actual.get('non_target_proof')) is str
                and bool(actual['non_target_proof']),
                'S03 destination edge candidate pair or zero-credit verdict differs')
    limitations = record.get('limitations')
    require(type(limitations) is list
            and any('D10 proves the WouldBlock guard outcome' in item
                    and 'not a claim that retry completion is guaranteed' in item for item in limitations)
            and any('LLVM emitted no MC/DC records' in item for item in limitations),
            'S03 destination edge limitations or coverage boundary differs')


def verify_s03_supplements(root):
    from runtime_source import validate_runtime_source

    for name, digest in S03_SUPPLEMENTS.items():
        record = read_s03_supplement(root, name, digest)
        if name == 'udp-destination-daemon-current-4689c2e4.json':
            check_s03_current_refresh(root)
            check_s03_destination_refresh(root, record)
        elif name.startswith('udp-destination-daemon-current'):
            # The release campaign separately replays the retained binary and profiles.
            version = (1 if name == 'udp-destination-daemon-current-3bec03e0.json'
                       else 3 if name in {'udp-destination-daemon-current.json',
                                          'udp-destination-daemon-current-86f043a2.json',
                                          'udp-destination-daemon-current-f9a82a1a.json'} else 2)
            require(record['schema'] == f'technitiumdns-rs.s03-udp-destination-current-release.v{version}'
                    and len(record['observations']) == 4 and len(record['pairs']) == 6
                    and record['review_status'] == 'pending independent review',
                    'S03 destination release scope or review changed')
        elif name == 'udp-destination-edge-current.json':
            base_name = 'udp-destination-daemon-current.json'
            base_path = root / 'evidence/s03' / base_name
            base_record = read_s03_supplement(root, base_name, S03_SUPPLEMENTS[base_name])
            check_s03_destination_edge(record, base_record,
                                       hashlib.sha256(base_path.read_bytes()).hexdigest())
        elif name == 's03-q045-current-source.json':
            source_commit = record.get('source_commit')
            flow = record.get('source_flow')
            parent = record.get('parent_report')
            inventory = record.get('inventory')
            expected_flow = {
                'transport_source_sha256': 'b7a3ac49783208121fff32e5f0690cdaac0e09c6c03c01e907f16cd8487f0a25',
                'daemon_source_sha256': 'c704ee94860ae2254db564876c209b8bb41c57cd888c7ec77fb0e2e0ff948b6d',
                'destination_constructor_call_sites': {'bind_dns': 31, 'serve_datagrams': 200},
                'dns_listener_flow': {'bind_dns': 130, 'listener_retains_udp': 131, 'serve_udp': 370},
                'constructor_evaluations_per_daemon': 2,
                'feature_note': 'default features exclude the separate cfg(feature = dnscrypt) listener',
            }
            parent_path = root / 'evidence/s03/current-refresh-0af69deb/udp-destination.json'
            require(record['schema'] == 'technitiumdns-rs.s03-daemon-udp-destination-current.v2'
                    and source_commit == '0af69debcbb78ac4adff14f9b963bcb38573bd2d'
                    and record['crate_tree'] == '858cfb6bada525883806fdddeb7fb3632b64c01e'
                    and len(record['repetitions']) == 2
                    and all(len(trial) == 2 for trial in record['repetitions'])
                    and [pair['site'] for pair in record['pairs']] ==
                    ['S03-UDP-DEST-D01', 'S03-UDP-DEST-D03']
                    and [pair['verdict'] for pair in record['pairs']] == [
                        'eligible daemon release two-call-site pair; independent review pending',
                        'eligible daemon release singleton pair; independent review pending']
                    and record['coverage_credit'] == {
                        'candidate_pairs': 2, 'independently_accepted_pairs': 0,
                        'critical_denominator': None, 'release_coverage_percent': None}
                    and record['review_status'] == 'pending independent pair and source review'
                    and flow == expected_flow
                    and type(parent) is dict
                    and parent == {'path': 'evidence/s03/current-refresh-0af69deb/udp-destination.json',
                                   'sha256': hashlib.sha256(parent_path.read_bytes()).hexdigest()}
                    and type(record.get('runtime_source')) is dict
                    and record['runtime_source'].get('schema') == 3,
                    'S03 current-source destination pairs, source flow or zero-credit status changed')
            inventory_path = root / 'evidence/s03/current-refresh-0af69deb/inventory.json.gz'
            require(inventory == {
                'path': 'evidence/s03/current-refresh-0af69deb/inventory.json.gz',
                'sha256': hashlib.sha256(inventory_path.read_bytes()).hexdigest()},
                'S03 current-source inventory digest differs')
            from verify_s03_refresh_inventory import validate as validate_s03_inventory

            with gzip.open(inventory_path, 'rt', encoding='utf-8') as stream:
                validate_s03_inventory(json.load(stream), require_current=False)
        elif name == 'canonical-peer-condition-pairs.json':
            require(record['scope'] == 'S03-UDP-DEST' and len(record['daemon_observations']) == 3
                    and len(record['daemon_pairs']) == 2 and record['daemon_release_credit'] is False,
                    'S03 canonical peer observations or credit differ')
        elif name.startswith('replay-udp-destination-current-'):
            check_s03_destination_replay(name, record)
        else:
            require(record['case'] == 'S03-EVIDENCE-QUALIFICATION-001'
                    and record['accepted_pair_credit_delta'] == 0 and record['independent_review'] == 'pending'
                    and record['current_qualification']['native_exit'] == 1,
                    'S03 checker regression manifest changed scope')
            validate_runtime_source(record['runtime_source'], root, record['reconciled_parent_commit'],
                                    require_current=False)


def verify_s03_checker_archive(root):
    """Retain the historical checker run without current-runtime or review credit."""
    from runtime_qualification import qualify_runtime_source
    from runtime_source import objects

    path = root / 'evidence/s03/evidence-qualification-validation.json'
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() ==
            '40ff0ba79ebbd9fe90efb02bdff9f9856234c306c92875639fab042725e9c4b6',
            'archived checker qualification changed')
    record = json.loads(raw)
    require(record['case'] == 'S03-EVIDENCE-QUALIFICATION-001'
            and same_record(record['accepted_pair_credit_delta'], 0)
            and record['release_critical_denominator'] is record['release_coverage_percent'] is None
            and record['independent_review'] == 'pending'
            and record['current_qualification']['native_exit'] == 1,
            'archived checker scope or credit differs')
    for key in ('baseline_commit', 'reconciled_parent_commit'):
        qualify_runtime_source(record['runtime_source'], root, record[key], require_current=False)
    require(objects(root, record['archived_fixture_commit']) ==
            objects(root, record['archived_fixture_runtime_commit']), 'archived checker fixture runtime differs')
    producer = 'c3ed4ce51372fdf058b2eec079ceaa3c739715a2'
    for name, digest in record['verification_tool_sources'].items():
        original = subprocess.check_output(['git', 'show', producer + ':' + name], cwd=root)
        require(hashlib.sha256(original).hexdigest() == digest, 'archived checker tool source differs')
    return record['full_reference_discovery']['tests']


def check_s03_current_refresh(root):
    """Validate the committed 4689c2e4 inventory, crosswalk, and dispositions."""
    from verify_s03_refresh_inventory import controls as inventory_controls
    from verify_s03_refresh_inventory import validate as validate_inventory
    from s03_mapping_dispositions import controls as mapping_disposition_controls
    from s03_mapping_dispositions import validate as validate_mapping_dispositions

    decision_tools = root / 'tools/decision-coverage'
    if str(decision_tools) not in sys.path:
        sys.path.insert(0, str(decision_tools))
    import s03_current_release_scopes

    folder = root / 'evidence/s03/current-refresh-4689c2e4'
    build = json.loads((folder / 'build.json').read_bytes())
    inventory_path = folder / 'inventory.json.gz'
    inventory = json.loads(gzip.decompress(inventory_path.read_bytes()))
    mapping = json.loads((folder / 'release-scope-mapping.json').read_bytes())
    dispositions = json.loads((folder / 'mapping-dispositions.json').read_bytes())
    summary = json.loads((folder / 'summary.json').read_bytes())

    require(build == inventory.get('build')
            and build.get('source_commit', '').startswith('4689c2e4'),
            'S03 current refresh build and inventory identity differ')
    validate_inventory(inventory, require_current=True)
    require(inventory_controls(inventory) == 15,
            'S03 current refresh inventory rejection controls differ')

    s03_current_release_scopes.validate(mapping)
    require(mapping.get('source_commit') == build['source_commit']
            and mapping.get('binary_sha256') == build['binary_sha256']
            and mapping.get('inventory_path') == inventory_path.relative_to(root).as_posix()
            and mapping.get('inventory_sha256') == hashlib.sha256(inventory_path.read_bytes()).hexdigest()
            and mapping.get('profile_sha256') == build['retained_sha256']['inventory.profdata']
            and mapping.get('accepted_pair_credit') == 0
            and mapping.get('release_critical_denominator') is None
            and mapping.get('release_coverage_percent') is None
            and s03_current_release_scopes.controls(mapping) == 16,
            'S03 current refresh map binding, rejection controls, or zero-credit scope differs')

    require(validate_mapping_dispositions(dispositions, inventory_path)
            == {'duplicate_mapping_names': 6, 'explained_zero_counter_placeholders': 6,
                'exported_branches': 15, 'unique_physical_symbols': 2,
                'duplicate_physical_symbols': 4, 'counterless_functions_retained': 127}
            and mapping_disposition_controls(dispositions, inventory_path) == 13,
            'S03 current refresh mapping dispositions or rejection controls differ')

    scope_fields = ('compiled_source_spans', 'compiled_occurrences', 'source_decision_facts',
                    'current_function_bodies', 'ambiguous_function_names')
    scope_summary = {scope: {key: row[key] for key in scope_fields}
                     for scope, row in mapping['scopes'].items()}
    mapping_summary = {
        'accepted_pair_credit': mapping['accepted_pair_credit'],
        'ambiguous_function_owner_decisions': len(mapping['unresolved_function_owners']),
        'candidate_site_memberships': mapping['candidate_site_memberships'],
        'proposed_source_files': len(mapping['proposed_source_files']),
        'release_coverage_percent': mapping['release_coverage_percent'],
        'release_critical_denominator': mapping['release_critical_denominator'],
        'shared_s03_s05_sources': len(mapping['shared_s03_s05_sources']),
        'shared_source_sites_pending_owner_review': len(mapping['shared_source_sites_pending_owner_review']),
        'unique_candidate_source_spans': mapping['unique_candidate_source_spans'],
        'unresolved_selected_source_sites': len(mapping['unresolved_selected_source_sites']),
        'candidate_relocations': len(mapping['candidate_relocations']),
        'transport_files_with_functions_without_current_anchor': len(
            mapping['transport_functions_without_current_function_anchor']),
        'outside_selected_s03_review_path_sites': len(mapping['outside_s03_review_path_sites']),
    }
    require(summary == {
        'schema': 'technitiumdns-rs.s03-refresh-summary.v1',
        'source_commit': build['source_commit'],
        'binary_sha256': build['binary_sha256'],
        'inventory_sha256': hashlib.sha256(inventory_path.read_bytes()).hexdigest(),
        'inventory_totals': inventory['totals'],
        'mapping_summary': mapping_summary,
        'scopes': scope_summary,
        'release_source_site_crosswalk': mapping['release_source_site_crosswalk'],
        'source_site_crosswalk': mapping['source_site_crosswalk'],
        'status': 'current-source inventory and six-scope mapping only; no operational replay or coverage credit',
    }, 'S03 current refresh summary differs from its inventory or release map')
    return {'inventory_controls': 15, 'mapping_controls': 16,
            'mapping_disposition_controls': 13, 'accepted_pair_credit': 0,
            'release_critical_denominator': None, 'release_coverage_percent': None}


def check_s03_destination_refresh(root, record):
    """Validate the zero-credit Q045 release capture and its exact inventory."""
    from runtime_source import validate_runtime_source

    require(record.get('schema') == 'technitiumdns-rs.s03-daemon-udp-destination-current.v2'
            and record.get('review_status') == 'pending independent pair and source review',
            'S03 current destination refresh schema or review status differs')
    source_commit = record.get('source_commit')
    require(type(source_commit) is str and re.fullmatch(r'[0-9a-f]{40}', source_commit) is not None,
            'S03 current destination refresh source commit is malformed')
    validate_runtime_source(record.get('runtime_source'), root, source_commit)

    binary_digest = record.get('binary_sha256')
    require(type(binary_digest) is str and re.fullmatch(r'[0-9a-f]{64}', binary_digest) is not None,
            'S03 current destination refresh binary digest is malformed')
    inventory = record.get('inventory')
    expected_inventory_path = 'evidence/s03/current-refresh-4689c2e4/inventory.json.gz'
    require(type(inventory) is dict and inventory == {
        'path': expected_inventory_path,
        'sha256': 'e4d8df51cb6a8421f6013cf61bcc36006404061007de95f7bb1ca8e3163f2800',
    }, 'S03 current destination refresh inventory pin differs')
    inventory_path = root / expected_inventory_path
    inventory_record = json.loads(gzip.decompress(inventory_path.read_bytes()))
    build_path = root / 'evidence/s03/current-refresh-4689c2e4/build.json'
    build = json.loads(build_path.read_bytes())
    require(hashlib.sha256(build_path.read_bytes()).hexdigest() == record.get('build_json_sha256')
            and inventory_record.get('build') == build
            and build.get('source_commit') == source_commit
            and build.get('runtime_source') == record.get('runtime_source')
            and build.get('binary_sha256') == binary_digest
            and build.get('llvm_sha256') == record.get('llvm_sha256'),
            'S03 current destination refresh build, inventory, and runtime identity differ')
    require(hashlib.sha256(inventory_path.read_bytes()).hexdigest() == inventory['sha256'],
            'S03 current destination refresh inventory digest differs')

    expected_source_flow = {
        'transport_source_sha256': 'b7a3ac49783208121fff32e5f0690cdaac0e09c6c03c01e907f16cd8487f0a25',
        'daemon_source_sha256': 'c704ee94860ae2254db564876c209b8bb41c57cd888c7ec77fb0e2e0ff948b6d',
        'destination_constructor_call_sites': {'bind_dns': 31, 'serve_datagrams': 200},
        'dns_listener_flow': {'bind_dns': 130, 'listener_retains_udp': 131, 'serve_udp': 370},
        'constructor_evaluations_per_daemon': 2,
        'feature_note': 'default features exclude the separate cfg(feature = dnscrypt) listener',
    }
    require(record.get('source_flow') == expected_source_flow
            and record.get('source_sites') == {
                'new': [46, 12, 'Destination3new'],
                'send': [81, 23, 'Destination4send'],
            }
            and record.get('configuration') ==
            'Linux x86_64 default-feature optimized tdnsd; two isolated loopback repetitions'
            and record.get('parent_report') is None
            and re.fullmatch(r'net:\[[0-9]+\]', str(record.get('network_namespace'))) is not None,
            'S03 current destination refresh source flow or configuration differs')
    for key in ('collector_sha256', 'source_sha256', 'helper_sha256'):
        value = record.get(key)
        if key == 'helper_sha256':
            require(type(value) is str and re.fullmatch(r'[0-9a-f]{64}', value) is not None,
                    'S03 current destination refresh helper digest is malformed')
        else:
            require(type(value) is str and re.fullmatch(r'[0-9a-f]{64}', value) is not None,
                    f'S03 current destination refresh {key} is malformed')
    tool_sources = {
        'collector_sha256': root / 'tools/decision-coverage/s03_daemon_udp_destination_current.py',
        'source_sha256': root / 'crates/tdns-transport/src/udp_destination.rs',
        'helper_sha256': root / 'tools/decision-coverage/s03_daemon_udp_destination.py',
    }
    require(all(hashlib.sha256(path.read_bytes()).hexdigest() == record[key]
                for key, path in tool_sources.items()),
            'S03 current destination refresh source or collector digest differs')
    crate_tree = subprocess.check_output(['git', 'rev-parse', f'{source_commit}:crates'],
                                         cwd=root, text=True).strip()
    require(record.get('crate_tree') == crate_tree,
            'S03 current destination refresh crate tree differs')
    require(type(record.get('llvm_sha256')) is dict
            and set(record['llvm_sha256']) == {'llvm-cov', 'llvm-profdata', 'llvm-readobj'}
            and all(type(value) is str and re.fullmatch(r'[0-9a-f]{64}', value) is not None
                    for value in record['llvm_sha256'].values()),
            'S03 current destination refresh LLVM tool digests are malformed')

    query = bytes.fromhex('530101000001000000000000') + b'\x07example\x04test\x00' + bytes.fromhex('00010001')
    expected_cases = ('wildcard', 'concrete')
    expected_sites = {'new': (2, 'S03-UDP-DEST-D01'), 'send': (1, 'S03-UDP-DEST-D03')}
    observations = []
    for repetition, trial in enumerate(record.get('repetitions', []), 1):
        require(type(trial) is list and len(trial) == len(expected_cases),
                'S03 current destination refresh repetition is incomplete')
        for case, row in zip(expected_cases, trial, strict=True):
            expected_case = f'S03-UDP-DEST-DAEMON-{case.upper()}'
            response = bytes.fromhex(row.get('response_hex', ''))
            require(row.get('case') == expected_case
                    and row.get('application') == 'REFUSED from 127.0.0.1 with matching ID and question'
                    and row.get('exit_code') == 0
                    and row.get('binary_sha256') == binary_digest
                    and row.get('response_source_ip') == '127.0.0.1'
                    and row.get('response_source_port_matches_listener') is True
                    and len(response) == 30
                    and response[:4] == bytes.fromhex('53018105')
                    and response[12:] == query[12:],
                    f'{expected_case}: current destination application result differs')
            for digest_key in ('profile_sha256', 'export_sha256', 'stdout_sha256', 'stderr_sha256'):
                digest = row.get(digest_key)
                require(type(digest) is str and re.fullmatch(r'[0-9a-f]{64}', digest) is not None,
                        f'{expected_case}: {digest_key} is malformed')
            sites = row.get('sites')
            require(type(sites) is dict and set(sites) == set(expected_sites),
                    f'{expected_case}: current destination site set differs')
            for site, (count, _) in expected_sites.items():
                observed = sites[site]
                expected_counts = ((count, 0) if case == 'wildcard' else (0, count))
                require(observed.get('function_count') == count
                        and (observed.get('true_count'), observed.get('false_count')) == expected_counts
                        and type(observed.get('compiled_occurrence')) is str
                        and observed.get('compiled_occurrence'),
                        f'{expected_case}: {site} compiled outcome differs')
            observations.append(row)
    require(len(record.get('repetitions', [])) == 2
            and len({row['profile_sha256'] for row in observations}) == 4,
            'S03 current destination refresh profile repetitions are not independent')

    pairs = record.get('pairs')
    require(type(pairs) is list and len(pairs) == len(expected_sites),
            'S03 current destination refresh candidate pair count differs')
    for pair, (site, (count, case_id)) in zip(pairs, expected_sites.items(), strict=True):
        wildcard = observations[0]['sites'][site]
        concrete = observations[1]['sites'][site]
        require(all(row['sites'][site]['compiled_occurrence'] == wildcard['compiled_occurrence']
                    for row in observations)
                and pair == {
                    'site': case_id,
                    'cases': ['S03-UDP-DEST-DAEMON-WILDCARD', 'S03-UDP-DEST-DAEMON-CONCRETE'],
                    'compiled_occurrence': wildcard['compiled_occurrence'],
                    'verdict': ('eligible daemon release two-call-site pair; independent review pending'
                                if site == 'new' else
                                'eligible daemon release singleton pair; independent review pending'),
                }
                and (wildcard['true_count'], wildcard['false_count']) == (count, 0)
                and (concrete['true_count'], concrete['false_count']) == (0, count),
                f'{case_id}: current destination candidate pair differs')
    require(record.get('coverage_credit') == {
        'candidate_pairs': 2,
        'independently_accepted_pairs': 0,
        'critical_denominator': None,
        'release_coverage_percent': None,
    }, 'S03 current destination refresh grants coverage credit')


def verify_s03(root):
    from s03_cohort import SELECTOR, current_cohort

    all_paths = sorted((root / 'evidence/s03').glob('*.json'))
    additional = S03_FOLLOWUP | set(DECISION_FILES.values()) | set(S03_SUPPLEMENTS) | {(root / SELECTOR).name}
    require({path.name for path in all_paths if path.name in additional} == additional,
            'S03 follow-up evidence set is incomplete')
    current_cohort(root)
    paths = [path for path in all_paths if path.name not in additional]
    for path in paths:
        check_transport(path.stem, json.loads(path.read_bytes()))
    verify_group(root, paths, '573055fb7c4a3913ae7a6c61bd12474215711f5d045b455a849b76fce44b48ac',
                 'S03 transport and decision summaries')
    verify_s03_supplements(root)
    qualification = [root / 'evidence/s03' / name for name in DECISION_FILES.values()]
    qualification += [root / 'evidence/s15/doq-cache-qualification' / name
                      for name in ('netem.json', 'mixed-ttl.json', 'allocations.json', 'socket-recovery.json', 'msrv-replays.json')]
    verify_group(root, qualification, '9525b708f15d53130e1c156b1fdc8a61acea9522405c74b94138958b9ec8ef2d',
                 'S03/S05 release branch observations and S15 packet loss and pressure')
    verify_group(root, sorted((root / 'evidence/s03/doq-query-bounds').glob('*.json')),
                 'a78fd165d351cbfcb11b5416c566de7fe9ab11126e5f0b9e6a5eec1f8ce76120',
                 'S03 public DoQ query bounds and per-invocation source observations')
    # The b83dc4c1 profiles describe a different build. Compare the submitted
    # bytes before reading any source-dependent mappings in its own checkout.
    from archived_s03_fixture import archived_root

    archive = archived_root()
    paths = [root / name for name in S03_CHECKSUMS] + qualification
    paths.append(root / 'evidence/s15/doq-cache-profile-68700e9.json')
    for folder in ('current', 'doq-query-bounds'):
        relative = f'evidence/s03/{folder}'
        submitted = sorted((root / relative).glob('*.json'))
        require([p.name for p in submitted] == sorted(p.name for p in (archive / relative).glob('*.json')),
                f'S03 archived file set differs: {folder}')
        paths.extend(submitted)
    for path in paths:
        require(path.read_bytes() == (archive / path.relative_to(root)).read_bytes(),
                f'S03 archived evidence differs: {path.name}')
    verify_s03_checker_archive(root)
    verify_s03_followup(archive)
    verify_doq_qualification(archive)


def verify_s04_decisions(root):
    expected = {
        'advanced-select-ipv6-decisions': (case_ids('S04-LISTENER', 4), 2),
        'cname-guard-decisions': (case_ids('S04-ALLOW', 4), 3),
        'forwarding-decisions': (case_ids('S04-ROUTE', 8), 4),
        'report-mode-decisions': ([*range(721, 729), *range(621, 629)], 4),
    }
    paths = sorted((root / 'evidence/s04').glob('*-decisions.json'))
    require({p.stem for p in paths} == set(expected), 'S04 decision summary set differs')
    for path in paths:
        check_decision(json.loads(path.read_bytes()), *expected[path.stem], path.stem)
    verify_group(root, paths, 'd2d3a4790f822617c12fe77f0edc01288643d5dc890ff77c2eead25a3204a618',
                 'S04 decision summaries')
    return paths


def verify_s04_policy(root, paths):
    verify_group(root, sorted((root / 'evidence/s04/current').glob('*.json')),
                 '784f3c9e1c1b2d7da7f6ec77631f05c1347012f20820ffa736cad91476474209', 'archived S04 decisions')
    verify_group(root, sorted((root / 'evidence/s04/policy-accf4b56').glob('*.json')),
                 'eb7352aeb0b8506370c9623000e0cf349ba811d90cac8baa2d66ea5ab090fa72', 'S04 policy refresh')
    verify_group(root, sorted((root / 'evidence/s04/policy-68dc24e0').glob('*.json')),
                 '00f46dbf6dcea17b69d26b025dead53e3bc1ab9d0695349c5f8493ac9ab33c25', 'S04 policy before the saved policy command')
    # Pin a single ordered list for both checksum and source verification.
    cohorts = (
        ('ef475e9c47dd91a564fa4f7c237122b8b23b7d5d',
         'be3ced8ac0a3c642697cb3df6e5e034c333f89e64773a0bb0736de2dde8a27dd'),
        ('1ae0e49c8174ca8eae70eb483a6b864b7c1bfc93',
         '57aa6c6dea070f6e13edd8eb9797501c2a6d8471a3ae5b2e1b1586a1c1678bd9'),
        ('1029825ca24d30e259478778b705466b249deb31',
         '59694c59fd5583ed153929fa57b95a80e833104aecbae8e3e09d2d58735a94c9'),
        ('7212323b4e05c1e5013dd3c360d8ef0a9288646c',
         '4b8101b3d24d266f5cd5f295a025e89b73f74dc0b6ec1e88ac5d0bb474d88326'),
        ('b142287c1796e412e798a9d43461815f23a2f7a1',
         'a0ba71c5e7bc9af4215f58ff1418386a4274a66562ebaba5fbb3c6be2b606dfd'),
        ('d8bcf33829fd3b5b3b27526a07a62fa59c6da715',
         '844216752d5b1d90ceff023f8a72cb8b70dc8b84de15892799bd0d39acfefabf'),
    )
    for commit, digest in cohorts:
        folder = root / 'evidence/s04' / f'policy-{commit[:8]}'
        verify_group(root, sorted(folder.glob('*.json')), digest, f'S04 policy at {commit[:8]}')
    verify_policy_decisions(root, paths, [commit for commit, _ in cohorts])



def verify_s04_refresh(root, paths, *, require_current_feed=True):
    import feed_replays

    verify_s04_policy(root, paths)
    feed = root / 'evidence/s04/feed-status/decisions.json'
    verify_group(root, [feed], '0acb59ed39f660446787cb4d4b443d50f7a4d11c21dc0462e94f3aa778a1b207', 'S04 daemon feed paths')
    validate_feed_decisions(archived_root(), json.loads(feed.read_bytes()))
    folder = feed.parent
    for revision, digest in (*feed_replays.ARCHIVES, feed_replays.CURRENT):
        verify_group(root, [folder / f'decisions-{revision}.json'], digest, f'S04 feed at {revision}')
    current = folder / f'decisions-{feed_replays.CURRENT[0]}.json'
    return validate_current_feed(root, json.loads(current.read_bytes()),
                                 require_current=require_current_feed)


def check_worker_trials(report):
    backends = ['hickory', 'mock']
    for group in ('cache_first', 'forwarding_outcomes', 'forwarding_worker_owned_lookups',
                  'local_and_forwarding', 'same_view_deadlines', 'solitary_cancellation', 'worker_owned_lookups'):
        require([r['backend'] for r in report.get(group, [])] == backends, f'S05 missing worker trials: {group}')
    cancellation = report['forwarding_cancellation']
    require(cancellation['case'] == 'S05-SHARING-002'
            and [r['backend'] for r in cancellation['trials']] == backends, 'S05 cancellation trials differ')
    require([(r['backend'], r['case']) for r in report['views']] ==
            [(b, case) for b in backends for case in ('S05-VIEW-001', 'S05-VIEW-002', 'S05-VIEW-002')],
            'S05 worker view cases differ')


ENCRYPTED_TRIALS = [(b, t) for b in ('hickory', 'mock') for t in ('dot', 'doh2')]


def check_encrypted(report):
    rows = report['results']
    require(report['case'] == 'S05-FORWARD-002' and report['udp_observer_control'] is True
            and [(r['backend'], r['transport']) for r in rows] == ENCRYPTED_TRIALS,
            'S05 encrypted observer control or trial matrix differs')
    for row in rows:
        require(row['warm_peer_requests'] == 0 and row['accepted_connections'] == 1
                and row['two_cold_queries_reused_connection'] is True
                and row['wrong_source_control_rejected'] is True and row['wrong_transport_control_rejected'] is True
                and all(row[k]['dns_requests'] == row[k]['udp_requests'] == 0 for k in ('untrusted', 'wrong_name')),
                'S05 encrypted trial activity differs')


def check_encrypted_cancel(report):
    rows = report['trials']
    require(report['case'] == 'S05-SHARING-002'
            and [(r['backend'], r['transport']) for r in rows] == ENCRYPTED_TRIALS,
            'S05 encrypted cancellation matrix differs')
    for row in rows:
        require(row['caller_expired'] is True and row['held_requests_at_expiry'] == 1
                and row['requests_after_expiry'] == 0 and row['cancelled_replies'] == 1
                and row['fresh_answer'] == '192.0.2.2' and row['fresh_requests'] == 1
                and row['accepted_connections'] == 2 and len(row['queries']) == 2
                and all(q['transport'] == row['transport'] and q['source'] == '127.0.0.22'
                        and q['listener'] == '127.0.0.12:8853' and q['question'] == 'lab.example.com.'
                        for q in row['queries']), 'S05 encrypted cancellation or recovery differs')


def check_encrypted_reuse(report, corrected):
    rows = report['trials']
    require(report['case'] == 'S05-SHARING-002'
            and [(r['backend'], r['transport']) for r in rows] == ENCRYPTED_TRIALS,
            'S05 same-client encrypted trial matrix differs')
    for row in rows:
        mock_dot = (row['backend'], row['transport']) == ('mock', 'dot')
        failed = mock_dot and not corrected
        reconnect = mock_dot and corrected
        rejected_late_reply = row['transport'] == 'doh2' or reconnect
        queries = row['queries']
        require(row['held_requests_at_expiry'] == 1 and row['requests_after_expiry'] == 0
                and row['followup_answer'] == (None if failed else '192.0.2.2')
                and row['followup_error'] == ('transaction_mismatch' if failed else None)
                and row['followup_peer_requests'] == 1
                and row['accepted_connections'] == (2 if reconnect else 1)
                and row['same_observed_connection'] is (not reconnect)
                and row['late_replies_rejected'] == int(rejected_late_reply)
                and len(queries) == 2
                and all(q['transport'] == row['transport'] and q['source'] == '127.0.0.22'
                        and q['listener'] == '127.0.0.12:8853' and q['question'] == 'lab.example.com.'
                        and q['alpn'] == ('dot' if row['transport'] == 'dot' else 'h2')
                        and q['sni'] == (None if row['backend'] == 'hickory' and row['transport'] == 'dot'
                                         else 'peer.lab.example.com') for q in queries),
                'S05 same-client encrypted recovery or peer trace differs')


def check_resolver_egress(report):
    phases = [(backend, phase) for backend in ('hickory', 'mock')
              for phase in ('a-initial', 'b-initial', 'a-retained')]
    phases.extend((backend, phase) for backend in ('hickory', 'mock')
                  for phase in ('b-missing', 'b-retained-after-removal', 'a-after-removal'))
    phases.extend((backend, phase) for backend in ('hickory', 'mock')
                  for phase in ('b-retained-after-restore', 'b-restored'))
    hickory_attempts = {
        'a-initial': 1, 'b-initial': 1, 'a-retained': 0,
        'b-missing': 3, 'b-retained-after-removal': 2, 'a-after-removal': 0,
        'b-retained-after-restore': 1, 'b-restored': 1,
    }
    trials = []
    events = []
    for backend, phase in phases:
        missing = phase in ('b-missing', 'b-retained-after-removal')
        question = f'{backend}-{phase}.lab.example.com.'
        trials.append(dict(backend=backend, phase=phase, question=question,
                           answer=None if missing else '192.0.2.1',
                           error='address_unavailable' if missing else None,
                           connection_attempts=hickory_attempts[phase] if backend == 'hickory' else 1))
        if not missing:
            events.append(dict(question=question,
                               source='192.0.2.11' if phase.startswith('b-') else '192.0.2.10',
                               listener='192.0.2.200', transport='udp'))
    expected = dict(cases=['S03-EGRESS-001', 'S03-EGRESS-002'], integration='S05',
                    trials=trials, minimum_quiet_ms=50,
                    quiet_windows_verified=True, peer_events=events,
                    negative_controls_rejected=5)
    require(same_record(report, expected), 'S05 resolver egress outcomes or peer attribution differ')


def check_validation(report):
    cases = ('signed', 'altered_signature', 'wrong_delegation_key', 'insecure_delegation')
    rows = report['trials']
    require(report['case'] == 'S05-FORWARD-002'
            and [(r['transport'], r['scenario']) for r in rows] ==
            [(transport, case) for transport in ('dot', 'doh2') for case in cases]
            and all([m['validation'] for m in r['modes']] == [False, True] for r in rows),
            'S05 adapter validation matrix differs')


def iterative_queries(backend, scenario, validating):
    leaf = 'lab.example.com.'
    parent = 'example.com.'
    chain = []
    if backend == 'hickory':
        chain.extend((name, 2) for name in ('com.', parent, leaf))
    chain.append((leaf, 1))
    if validating:
        # The unsigned child receives a second NS lookup instead of a DNSKEY lookup.
        chain.append((leaf, 2 if scenario == 'insecure_delegation' else 48))
        for child, zone in ((leaf, parent), (parent, 'com.'), ('com.', '.')):
            chain.extend(((child, 43), (zone, 48)))
    return [{'name': name, 'type': kind, 'source': '127.0.0.22', 'cd': False, 'rd': False,
             'ecs': False, 'do': validating} for name, kind in chain]


def check_iterative_validation(report):
    cases = ('signed', 'altered_signature', 'wrong_delegation_key', 'insecure_delegation')
    modes = (('mock', False), ('hickory', False), ('hickory', True))
    matrix = [(case, backend, validating) for case in cases for backend, validating in modes]
    require(report.get('case') == 'S05-VALIDATION' and len(report['trials']) == len(matrix),
            'S05 iterative validation matrix differs')
    for row, (scenario, backend, validating) in zip(report['trials'], matrix, strict=True):
        bogus = validating and scenario in ('altered_signature', 'wrong_delegation_key')
        secure = validating and scenario == 'signed'
        proof = None if bogus else 'secure' if secure else 'insecure' if validating else 'indeterminate'
        answer = 'bogus_proof_rejected' if bogus else 'authenticated_address' if secure else 'plain_address'
        warm = dict(address=None if bogus else '192.0.2.1', proof=proof, rcode=None if bogus else 0,
                    ad=None if bogus else False, ede=None, signatures=int(secure),
                    validation_error='bogus_proof_rejected' if bogus else None)
        cold = dict(warm, ede=0 if backend == 'hickory' and not validating else None)
        expected = dict(scenario=scenario, backend=backend, validation=validating, cold=cold, warm=warm,
                        cold_queries=iterative_queries(backend, scenario, validating), warm_queries=[],
                        adapter_answer=answer, adapter_answer_queries=[], wrong_source_control_rejected=True,
                        wrong_do_control_rejected=True)
        require(same_record(row, expected),
                f'S05 iterative validation, peer activity, or controls differ for {scenario}/{backend}/{validating}')


def check_forwarded_validation(report):
    cases = [('signed', True), ('altered_signature', True), ('wrong_delegation_key', True),
             ('insecure_delegation', True), ('altered_signature', False)]
    require(report.get('case') == 'S05-FORWARD-002' and len(report['trials']) == len(cases),
            'S05 forwarded validation matrix differs')

    def outcome(proof, ede, signatures):
        bogus = proof is None
        return dict(address=None if bogus else '192.0.2.1', proof=proof,
                    rcode=None if bogus else 0, ad=None if bogus else False,
                    ede=ede, signatures=signatures,
                    validation_error='dnssec_bogus' if bogus else None)

    def question(name, kind, validating):
        return dict(name=name, type=kind, source='127.0.0.22', listener='127.0.0.12:8854', rd=True, cd=False,
                    ecs=False, **{'do': validating})

    leaf = 'lab.example.com.'
    for row, (scenario, validating) in zip(report['trials'], cases, strict=True):
        bogus = validating and scenario in ('altered_signature', 'wrong_delegation_key')
        secure = validating and scenario == 'signed'
        proof = None if bogus else 'secure' if secure else 'insecure' if validating else 'indeterminate'
        chain = [(leaf, 1)]
        if validating:
            chain.extend([(leaf, 2 if scenario == 'insecure_delegation' else 48),
                          (leaf, 43), ('example.com.', 48), ('example.com.', 43),
                          ('com.', 48), ('com.', 43), ('.', 48)])
            if scenario == 'insecure_delegation':
                chain.append(('example.com.', 48))
        expected = dict(scenario=scenario, validation=validating,
                        cold=outcome(proof, None if bogus else 0, int(secure)),
                        warm=outcome(proof, None, int(secure)),
                        checking_disabled=outcome('indeterminate', 0 if validating else None, 0),
                        cold_queries=[question(name, kind, validating) for name, kind in chain],
                        warm_queries=[question(leaf, 1, True)] if bogus else [],
                        checking_disabled_queries=[question(leaf, 1, False)] if validating else [],
                        separate_bypass_adapter=validating)
        require(same_record(row, expected),
                f'S05 forwarded validation outcome or peer trace differs for {scenario}/{validating}')


def verify_s05_summaries(root):
    folder = root / 'evidence/s05'
    # The partial refresh reused the historical report names in 5e86237f.
    partial = folder / 'native-source-13737268'
    verify_group(root, sorted(partial.glob('*.json')),
                 '2e0aa30798b091e2b10be3ee0b0ddf736deb701b9a7eb7605e11c95fc47a7013',
                 'S05 partial native capture at 13737268')
    checks = {
        'encrypted': check_encrypted,
        'encrypted-cancel': check_encrypted_cancel,
        'observations': check_worker_trials,
        'validation': check_validation,
    }
    paths = []
    for group, check in checks.items():
        path = folder / f'resolver-spike-{group}.json'
        check(json.loads(path.read_bytes()))
        paths.append(path)
    verify_group(root, paths, '2afe226ac3ffd5da5c802ecc6b09e1db40abf95a8490be9376133eebc95b92e7',
                 'S05 worker, encrypted and validation baselines')
    reuse = [folder / f'resolver-spike-encrypted-reuse{suffix}.json' for suffix in ('-before', '')]
    check_encrypted_reuse(json.loads(reuse[0].read_bytes()), False)
    check_encrypted_reuse(json.loads(reuse[1].read_bytes()), True)
    verify_group(root, reuse, 'a2216a737da9b87623a5374387cee78aa1497071b140247f8c61d8e47a3eb0ef',
                 'S05 recorded same-client encrypted adapter observations')
    egress = folder / 'resolver-spike-egress.json'
    check_resolver_egress(json.loads(egress.read_bytes()))
    verify_group(root, [egress], '411fa61c3103f7ff5b212e31a03ff555df883429390bba0010aa95df478e4fc0',
                 'S05 recorded resolver egress adapter observations')
    original = [folder / f'resolver-iterative-{kind}.json' for kind in ('inputs', 'reference')]
    verify_group(root, original, 'c07a30c3f2c6418f45503655f6882d7933b48e086ef6b5cb2021b4c27a99d876',
                 'S05 original iterative resolver captures')
    iterative = folder / 'resolver-spike-iterative-validation.json'
    check_iterative_validation(json.loads(iterative.read_bytes()))
    verify_group(root, [iterative], 'edc4d87f8152a3b0db38d6b523f10976d63d947561c6ce7c244e429b8e15049a',
                 'S05 iterative resolver baseline')
    forwarded = folder / 'resolver-spike-forwarded-validation.json'
    check_forwarded_validation(json.loads(forwarded.read_bytes()))
    verify_group(root, [forwarded], '888ca085283b5a3cd040fcb0fb94789e42b7c9e92cf8aa8828f5c424759d73e5',
                 'S05 recorded forwarded validation adapter observations')
    # Bind the reviewed schedules separately from the captured observations.
    inputs = [folder / f'resolver-{kind}-inputs.json' for kind in
              ('reply', 'signed-stale', 'stale', 'validation', 'views')]
    verify_group(root, inputs, '21803e731768d78d3f2c29befa58768381f5f3a993283ec5de2cb842e26d9c61',
                 'S05 input schedules')
