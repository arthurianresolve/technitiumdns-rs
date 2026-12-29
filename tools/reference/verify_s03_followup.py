"""Offline integrity and cross-observer checks for the Q045 S03 follow-up."""

import hashlib
import json
from pathlib import Path
import subprocess

from compare_policy_lists import require
from verify_s03_matrix import ledger, validate_reconciliation
from compare_wildcard_udp import compare, frozen_reference
from verify_s03_daemon_egress import validate as validate_daemon_egress_sources
from verify_s03_recursion_availability import validate as validate_recursion_availability
from verify_s03_loopback_policy import validate as validate_loopback_policy
from verify_s03_any_udp import validate as validate_any_udp
from verify_s03_dot_policy import validate as validate_dot_policy


COMMIT = '25cdaf3ca3620f66f2eece1454dcac5a3747ff9b'
CHECKSUMS = {
    'evidence/s03/daemon-listeners.json': 'c8cf56f17b26700cdb139a57ec1b986ed3a9125b1fb8fb9097a3152c51761556',
    'evidence/s03/daemon-upstreams.json': '7ef754a4514e0ed1db2e96a20fc2ce4d0f8938417bcde736b00f4a629c4a2348',
    'evidence/s03/daemon-admission.json': '11ea8994db2fdfb18d763c133b807c9ab67c78a25c661f682d8e4d0ecc6452c4',
    'evidence/s03/daemon-streams.json': '106f65386776a44e78f8735bbe656984cde6672abc5fe2014d98af4251f66426',
    'evidence/s03/release-reconciliation.json': '44616acd651404c36eebf85913cc1ec099f3cc5f766251abb222029addd0a781',
    'evidence/s03/daemon-matrix.json': 'a1c9e543fff8ff2a111997d59631de49215fa1ef6e4a978e00038a29406b9e60',
    'evidence/s03/daemon-branch-ledger.json': '87742b5fb042d8544769094f6a2db1554f212f42a0813abf9183e4c77edd8cf6',
    'evidence/s03/critical-coverage-status.json': '8a08c832abd149d3eb9c3e3e8c9ec878957cc99cd6e6d5ea194e3211d8e4a148',
    'evidence/s03/recursion-counter-replay-25cdaf3.json': '12ab567561fae5611ed66586565b7751058dd4102010ae9b02db5fd7e7709394',
    'evidence/s03/udp-counter-replay-25cdaf3.json': 'f1915dc865804858a5551eff75e5aaa9484ae201a108d52eb48e502f1c48d156',
    'evidence/s03/udp-destination-decisions-25cdaf3.json': 'c82bafd8fc1efe31d6e7ad1c9da4930c02efb103b2c1717c36c9716df377ae9f',
    'evidence/s03/udp-destination-site-map-25cdaf3.json': '147d15040f15ac0be12aef0fec9742cb9fc28ee41d112e40e8f21a9f5a86cbc6',
    'evidence/s03/release-instrumentation-a7dd593.json': '291e38499ef151fe50c07b6cbd2251cd152e3c3c08eeab425b666201f84ed12d',
    'evidence/s03/release-profile-pairs-64944a7.json': '858b2e3bd31644fb4c92350af587e13a9c19d84210dfddd11aa2cc96597b3c6f',
    'evidence/s03/release-scope-candidates-a7dd593.json': 'a0121b33799e8bd1a5a529a6a3ac95e68320c3fa870c964f621962d32f9c6249',
    'evidence/s03/udp-destination-harness-pairs-2ea9ffb.json': 'b0ddd7fdbae1a7e5b837e8886288104dedc6499f1788c4a22065e5c368962e84',
    'evidence/s03/udp-destination-daemon-pairs-804d233.json': '6acfc23285dbf73fae0836a6c8db817019e81a8f75d95d3f0c878105e2f4eff8',
    'evidence/s03/daemon-recursion-pair-e3ab05b.json': '3147926fbd824f04a922da8465c65f546dcf2b1e76dc6e85b427b7759dc95279',
    'evidence/s03/release-occurrences-8c8778e.json': '4699678c1db82f970cf4704de1826723dcd2b76e46ef5b36a03037769cb33f72',
    'evidence/s03/recursion-start-pairs-d43ed0b.json': '8e71e6520bc0d91b43a4061ce96458312b2ee8f9041191862a3f1d6c4a24a406',
    'evidence/s03/udp-d01-callsite-pair-d43ed0b.json': 'd232c13588771c8f969e78bc12a1b0f687678339dfeb87cad47b83002071e08c',
    'evidence/s03/egress-source-daemon-pairs-72b75e2.json': 'cdc8519cb2d08b453d14953768d1512d9c661c9aca3778ef15c44a04bf73a404',
    'evidence/s03/recursion-availability-pairs-bee5a1e.json': 'af48dad64c44d710f594b1e5533fec02ef912f2d8820ffbd3301b5016daef0f5',
    'evidence/s03/recursion-loopback-daemon-pair-ed0664f.json': '4921e745348a7c809867932f469b03cd23b7d94290ae35803596be60b958967e',
    'evidence/s03/udp-any-daemon-pairs-eba08a9.json': 'cab199ef4a777e06e9462411419593eed2d6875d4a5652c4ca61f8d0a0341004',
    'evidence/s03/dot-policy-daemon-pairs-6398c15.json': '2ba46e9c2e31b44e4803cf4459e5e7f89d97619d2bdc3beb744b04c541ac8ef1',
    'evidence/s03/listener-tls-pairs-7ece6e7.json': 'daa7aa4e7642fd9159b29d27a7e258ccee2b3b2300efb3e39bc3356b26609110',
    'evidence/s03/egress-source-pairs-e6cfebf.json': '3c15ffefd461af2058fefc6b19988c701191eb1ff9a7e59ae54f51f3093d1be5',
    'evidence/s03/q045/source-25cdaf3-reference.json': '5095182d6559e79da460475c43ea040f2dfbc101f612981eb32647afef4a8818',
    'evidence/s03/q045/source-25cdaf3-rust.json': 'e5dbbfeebfaf826ba7c1366ee87010132660bdc2ee8635131f9080c5b3a040c6',
    'evidence/s03/q045/handler-counters-25cdaf3.json': '008e1f33031a7377db022ff2f7d093b455443fbca42246532f73c8a3aa0f414f',
}
TOP_LEVEL = {Path(name).name for name in CHECKSUMS if Path(name).parent.name == 's03'}
COUNTS = {
    'wildcard4': {'127.0.0.2': 1, '127.0.0.3': 1},
    'concrete4': {'127.0.0.2': 2},
    'wildcard6': {'::1': 1, 'fe80::53': 1},
}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load(root, name):
    path = root / name
    require(sha(path) == CHECKSUMS[name], f'S03 follow-up digest mismatch: {name}')
    return json.loads(path.read_bytes())


def validate_counter_records(reference, candidate, handler, measured_crates):
    compare(reference, candidate)
    frozen = frozen_reference()
    require([{k: v for k, v in case.items() if k != 'destination_counts'}
             for case in reference['cases']] == frozen['cases'],
            'Q045 counter capture changed the pinned original outcomes')
    # compare() verifies the candidate snapshot at its commit. The caller
    # resolves COMMIT:crates in the checkout that supplied the archived run.
    require(reference['assemblies'] == frozen['assemblies']
            and candidate['commit'] == handler['commit'] == COMMIT
            and handler['crate_tree'] == measured_crates,
            'Q045 handler or runtime source identity differs')
    require(handler['case'] == 'S03-UDP-DEST-001'
            and handler['observer'] == 'tdns-transport::serve_udp handler'
            and len(handler['runs']) == 2,
            'Q045 handler counter run identity differs')
    reference_counts = {}
    for case in reference['cases']:
        counts = {}
        for row in case['destination_counts']:
            require(row['port'] == 54053, 'Q045 reference counter port differs')
            counts[row['ip']] = row['count']
        reference_counts[case['case']] = counts
    require(reference_counts == COUNTS, 'Q045 reference destination counts differ')
    for run in handler['runs']:
        normalized = {mode: {ip.strip('[]').split('%', 1)[0]: count
                             for ip, count in counts.items()}
                      for mode, counts in run.items()}
        require(normalized == reference_counts, 'Q045 Rust and reference handler counts differ')


def validate_decisions(recursion, udp, destination):
    for report, cases, pair_ids in (
        (recursion, [f'S03-RECURSE-{i:03}' for i in range(1, 5)],
         ['S03-RECURSE.guard.C1.S03-RECURSE-001.S03-RECURSE-002',
          'S03-RECURSE.guard.C2.S03-RECURSE-001.S03-RECURSE-003']),
        (udp, [f'S03-UDP-002-GLUE-{i:03}' for i in range(1, 5)],
         ['S03-UDP-002.glue-retry.C1', 'S03-UDP-002.glue-retry.C2']),
        (destination, ['S03-UDP-DEST-SEL-001', 'S03-UDP-DEST-SEL-002'],
         ['S03-UDP-DEST.new.C1', 'S03-UDP-DEST.send.C1']),
    ):
        require(report['commit'] == COMMIT
                and [row['case'] for row in report['observations']] == cases
                and [row['id'] for row in report['pairs']] == pair_ids
                and all(row['application'] == 'pass' for row in report['observations'])
                and len({row.get('evaluation', row.get('profile_sha256'))
                         for row in report['observations']}) == len(cases),
                'S03 current-source decision observations differ')
    for report, paths, pairs in (
        (recursion, [('F', 'F'), ('T', '-'), ('F', 'T'), ('T', '-')], [(0, 1), (0, 2)]),
        (udp, [('T', 'T'), ('F', '-'), ('T', 'F'), ('T', 'T')], [(0, 1), (0, 2)]),
    ):
        observations = report['observations']
        require([tuple(row['path']) for row in observations] == paths
                and all(row.get('build') == observations[0].get('build')
                        for row in observations),
                'S03 decision paths or build identities differ')
        for pair_record, (left, right) in zip(report['pairs'], pairs, strict=True):
            require(pair_record['evaluations'] == [observations[left]['evaluation'],
                                                   observations[right]['evaluation']]
                    and pair_record['verdict'] == 'eligible',
                    'S03 decision pair does not match attributed cases')
    require(destination['source_lines'] == {
        'Destination::new': 18, 'Destination::receive': 29, 'Destination::send': 44,
    } and [row['site'] for row in destination['blocked']] == ['Destination::receive']
            and len(destination['controls_rejected']) == 8,
            'S03 destination decision gap or controls differ')
    require(len({row['profile_sha256'] for row in destination['observations']}) == 2
            and all(row['binary_sha256'] == destination['binary_sha256']
                    for row in destination['observations']),
            'S03 destination profiles or binary differ')
    for row, expected in zip(destination['observations'], (True, False), strict=True):
        require(all(row['sites'][site]['function_count'] == 1
                    and row['sites'][site]['true_count'] + row['sites'][site]['false_count'] == 1
                    and row['sites'][site]['value'] is expected
                    and row['sites'][site]['true_count'] == int(expected)
                    for site in ('Destination::new', 'Destination::send')),
                'S03 destination singleton attribution differs')
    for pair_record, symbol in zip(destination['pairs'], ('Destination::new', 'Destination::send'), strict=True):
        require(pair_record['cases'] == [row['case'] for row in destination['observations']]
                and pair_record['compiled_occurrence'] == destination['observations'][0]['sites'][symbol]['compiled_occurrence']
                == destination['observations'][1]['sites'][symbol]['compiled_occurrence']
                and pair_record['verdict'].startswith('eligible singleton pair'),
                'S03 destination pair does not match compiled site')
    require(all(row['sites']['Destination::receive']['function_count'] > 1
                for row in destination['observations']),
            'S03 repeated receive gap differs')


def validate_site_map(site_map, destination):
    expected_sites = (
        (18, 12, ((1, 0), (0, 1))),
        (29, 12, ((3, 0), (0, 4))),
        (44, 23, ((1, 0), (0, 1))),
        (49, 12, ((0, 1), (0, 1))),
        (98, 16, ((0, 1), (0, 0))),
        (135, 40, ((0, 1), (0, 0))),
        (148, 16, ((0, 1), (0, 0))),
        (148, 47, ((0, 1), (0, 0))),
        (158, 27, ((1, 0), (0, 0))),
        (230, 27, ((0, 0), (0, 0))),
    )
    require(site_map['schema'] == 'technitiumdns-rs.s03-udp-destination-site-map.v1'
            and site_map['source_commit'] == destination['commit']
            and site_map['source_sha256'] == destination['inputs']['crates/tdns-transport/src/udp_destination.rs']
            and site_map['binary_sha256'] == destination['binary_sha256']
            and site_map['build'] == destination['build']
            and site_map['cases'] == [
                {key: observation[key] for key in ('case', 'profile_sha256', 'export_sha256')}
                for observation in destination['observations']
            ]
            and [(site['id'], site['line'], site['column'],
                  tuple(tuple(counts) for counts in site['case_counts']))
                 for site in site_map['sites']]
            == [(f'S03-UDP-DEST-D{index:02}', line, column, counts)
                for index, (line, column, counts) in enumerate(expected_sites, 1)],
            'S03 destination compiled site map differs from attributed profiles')
    markers = ('Destination3new', 'Destination7receive', 'Destination4send',
               'Destination4send', *(['receive_with_destination'] * 5),
               'send_from_destination')
    require(all(marker in site['compiled_occurrence']
                for marker, site in zip(markers, site_map['sites'], strict=True)),
            'S03 destination compiled site map has wrong owning functions')
    for symbol, index in (('Destination::new', 0), ('Destination::receive', 1),
                          ('Destination::send', 2)):
        require(all(site_map['sites'][index]['compiled_occurrence']
                    == observation['sites'][symbol]['compiled_occurrence']
                    and site_map['sites'][index]['case_counts'][case_index]
                    == [observation['sites'][symbol]['true_count'],
                        observation['sites'][symbol]['false_count']]
                    for case_index, observation in enumerate(destination['observations'])),
                'S03 destination compiled site map disagrees with credited observations')


def validate_release_mapping(root, release, crate_tree, site_map):
    stable = release['stable_msrv']
    nightly = release['nightly_condition_mapper']
    files = nightly['project_crate_files']
    paths = [row['path'] for row in files]
    require(release['schema'] == 'technitiumdns-rs.s03-release-instrumentation.v1'
            and release['source_commit'] == 'a7dd593bf357f048fe9b74c53cf5ff91dec10c30'
            and release['crate_tree'] == crate_tree
            and stable['mapped_branch_outcomes'] == 0
            and stable['mapped_files'] == 1780
            and nightly['mapped_branch_outcomes'] == 26876
            and nightly['mapped_files'] == 1667
            and len(files) == 63
            and sum(row['branch_outcomes'] for row in files) == 4180
            and paths == sorted(set(paths))
            and all(path.startswith('crates/') and (root / path).is_file()
                    and row['branch_outcomes'] > 0 for path, row in zip(paths, files, strict=True))
            and {row['path']: row['branch_outcomes'] for row in files}.get(
                'crates/tdns-transport/src/udp_destination.rs') == 20
            and nightly['udp_destination_sites'] == [
                {key: site[key] for key in ('line', 'column')} for site in site_map['sites']
            ]
            and release['release_critical_denominator'] is None
            and release['review_status'].startswith('candidate mapping only'),
            'S03 release mapping or unmeasured denominator differs')


def validate_release_pairs(root, report, crate_tree, *, require_current=True):
    require(type(require_current) is bool, 'S03 release-profile qualification mode must be boolean')
    cases = ('S03-EGRESS-DEADLINE-001', 'S03-EGRESS-DEADLINE-002',
             'S03-TLS-POLICY-001', 'S03-TLS-POLICY-002')
    pair_ids = ('S03-EGRESS.deadline.C1', 'S03-TLS-POLICY.provider.C1',
                'S03-TLS-POLICY.version.C1', 'S03-TLS-POLICY.digest.C1')
    require(report['schema'] == 'technitiumdns-rs.s03-release-profile-pairs.v1'
            and report['runtime_commit'] == '64944a7e0e51c0e280dcbe304e71160aa661d0c6'
            and report['crate_tree'] == crate_tree
            and report['build']['flags'] == '-C instrument-coverage -Z coverage-options=condition'
            and report['build']['profile'] == 'release'
            and report['build']['target'] == 'x86_64-unknown-linux-gnu'
            and [row['case'] for row in report['observations']] == list(cases)
            and [row['id'] for row in report['pairs']] == list(pair_ids)
            and report['controls_rejected'] == ['wrong binary', 'same case', 'reused profile',
                                                'wrong occurrence', 'lost outcome',
                                                'failed application', 'merged cases']
            and report['scope_limit'].startswith('Separate release-profile harness binary;')
            and report['review_status'] == 'pending independent review',
            'S03 release-profile pair identity or scope differs')
    for path, digest in report['inputs'].items():
        if require_current:
            observed = sha(root / path)
        else:
            # Runtime inputs predate the harness. Bind all archived bytes to
            # the commit that first published this immutable report and tools.
            producer = 'c7f44e459663b57b5e93cd85e4b3b2f576fbfcfe'
            archived = subprocess.check_output(['git', 'show', f'{producer}:{path}'], cwd=root)
            observed = hashlib.sha256(archived).hexdigest()
        require(observed == digest, f'S03 release-profile input differs: {path}')
    observations = report['observations']
    require(all(row['application'] == 'pass'
                and row['binary_sha256'] == report['build']['binary_sha256']
                for row in observations)
            and len({row['profile_sha256'] for row in observations}) == len(cases)
            and observations[0]['application_output'] ==
            'S03-EGRESS-DEADLINE-001 connected 127.0.0.1:54099'
            and observations[1]['application_output'] ==
            'S03-EGRESS-DEADLINE-002 timeout no-connection 127.0.0.1:54099'
            and observations[2]['application_output'] ==
            f'S03-TLS-POLICY-001 accepted-tls12 accepted-classical13 digest {report["build"]["certificate_sha256"]}'
            and observations[3]['application_output'].startswith(
                'S03-TLS-POLICY-002 rejected-tls12 rejected-classical13 digest ')
            and [row['peer_observation'] for row in observations] ==
            [None, None,
             'tls12 accepted TLSv1.2 dot\nclassical13 accepted TLSv1.3 dot',
             'tls12 rejected incompatible handshake\nclassical13 rejected incompatible handshake'],
            'S03 release-profile application or peer observations differ')
    for pair_record, (left, right) in zip(report['pairs'],
                                          ((0, 1), (2, 3), (2, 3), (2, 3)), strict=True):
        first = observations[left]['sites'][pair_record['id']]
        second = observations[right]['sites'][pair_record['id']]
        require(pair_record['cases'] == [cases[left], cases[right]]
                and pair_record['compiled_occurrence'] == first['compiled_occurrence']
                == second['compiled_occurrence']
                and [first['true_count'], first['false_count']] == [0, 1]
                and [second['true_count'], second['false_count']] == [1, 0]
                and pair_record['verdict'] ==
                'eligible release-profile harness pair; independent review pending',
                'S03 release-profile pair not bound to isolated condition occurrences')
    repeated = report['repetition']
    require(repeated['pair_ids'] == list(pair_ids)
            and repeated['binary_sha256'] != report['build']['binary_sha256']
            and repeated['certificate_sha256'] != report['build']['certificate_sha256']
            and [row['case'] for row in repeated['cases']] == list(cases)
            and len({row['profile_sha256'] for row in repeated['cases']}) == len(cases),
            'S03 independent release-profile repetition differs')
    for original, repeat in zip(observations, repeated['cases'], strict=True):
        require(repeat['site_counts'] == {site: [value['true_count'], value['false_count']]
                                           for site, value in original['sites'].items()}
                and repeat['peer_observation'] == original['peer_observation'],
                'S03 repeated condition counts or peer observations differ')
    require(repeated['cases'][2]['application_output'].endswith(
                repeated['certificate_sha256'])
            and repeated['cases'][3]['application_output'].startswith(
                'S03-TLS-POLICY-002 rejected-tls12 rejected-classical13 digest '),
            'S03 repeated TLS policy application result differs')


def validate_scope_candidates(root, candidate_map, release, site_map):
    expected = {'S03-RECURSE': 15, 'S03-UDP': 25, 'S03-UDP-DEST': 13,
                'S03-EGRESS': 59, 'S03-EARLY': 54, 'S03-TLS-POLICY': 22}
    require(candidate_map['schema'] == 'technitiumdns-rs.s03-release-scope-candidates.v1'
            and candidate_map['release_source_commit'] == release['source_commit']
            and candidate_map['crate_tree'] == release['crate_tree']
            and candidate_map['binary_sha256'] ==
            release['nightly_condition_mapper']['binary_sha256']
            and candidate_map['generator_sha256'] == sha(
                root / 'tools/decision-coverage/s03_release_scope_map.py')
            and {key: value['mapped_candidate_sites'] for key, value
                 in candidate_map['scopes'].items()} == expected
            and candidate_map['unique_selected_source_locations'] == 185
            and candidate_map['denominator'] is None
            and candidate_map['coverage_percent'] is None
            and candidate_map['status'].startswith('source-range candidate map;'),
            'S03 release scope candidate map or open denominator differs')
    source_lines = {}
    for path, digest in candidate_map['source_sha256'].items():
        blob = subprocess.check_output(['git', 'show', f"{release['source_commit']}:{path}"], cwd=root)
        require(hashlib.sha256(blob).hexdigest() == digest, f'S03 measured source differs: {path}')
        source_lines[path] = blob.decode().splitlines()
    locations = set()
    expected_source_only = {'S03-TLS-POLICY': [
        ('crates/tdns-resolver/src/backend.rs', 488, 'TLS route-mode predicate'),
        ('crates/tdns-resolver/src/backend.rs', 490, 'TLS configuration Result propagation')]}
    for name, scope in candidate_map['scopes'].items():
        sites = scope['sites']
        require(len(sites) == scope['mapped_candidate_sites']
                and scope['classification'].startswith('critical source-range candidates;')
                and [(site['path'], site['line'], site['column']) for site in sites]
                == sorted({(site['path'], site['line'], site['column']) for site in sites}),
                'S03 source candidate site order or classification differs')
        for site in sites:
            path, line = site['path'], site['line']
            ranges = scope['selected_source_ranges'][path]
            require(path in source_lines and 1 <= line <= len(source_lines[path])
                    and any(start <= line <= end for start, end in ranges)
                    and site['source_line'] == source_lines[path][line - 1].strip()
                    and site['nearest_function'] and site['branch_records'] >= 1,
                    'S03 source candidate location or expression differs')
            locations.add((path, line, site['column']))
        source_only = scope['source_only_obligations']
        require([(row['path'], row['line'], row['obligation']) for row in source_only]
                == expected_source_only.get(name, []),
                'S03 source-only obligation inventory differs')
        for row in source_only:
            path, line = row['path'], row['line']
            require(path in source_lines
                    and any(start <= line <= end for start, end
                            in scope['selected_source_ranges'][path])
                    and row['source_line'] == source_lines[path][line - 1].strip()
                    and row['classification'] == 'source-only; pair and daemon occurrence open'
                    and not any(site['path'] == path and site['line'] == line for site in sites),
                    'S03 source-only obligation source differs')
    require(len(locations) == 185
            and [(site['line'], site['column']) for site in
                 candidate_map['scopes']['S03-UDP-DEST']['sites']
                 if site['path'].endswith('/udp_destination.rs')]
            == [(site['line'], site['column']) for site in site_map['sites']],
            'S03 release destination candidate map differs from attributed site map')


def validate_receive_pair(root, report, crate_tree, *, require_current=True):
    require(type(require_current) is bool, 'S03 receive qualification mode must be boolean')
    source = root / 'crates/tdns-transport/src/udp_destination.rs'

    def input_sha(path):
        if require_current:
            return sha(root / path)
        producer = '7ece6e79532a37309091daae0cf9c8632fc057aa'
        data = subprocess.check_output(['git', 'show', f'{producer}:{path}'], cwd=root)
        return hashlib.sha256(data).hexdigest()

    require(report['schema'] == 'technitiumdns-rs.s03-udp-destination-harness-pairs.v1'
            and report['crate_tree'] == crate_tree
            and report['source_sha256'] == input_sha(str(source.relative_to(root)))
            and report['harness_sha256'] == input_sha('tools/decision-coverage/s03_udp_destination_single.rs')
            and report['collector_sha256'] == input_sha('tools/decision-coverage/s03_udp_destination_single.py')
            and report['profile'] == 'nightly optimized release harness'
            and [pair['site'] for pair in report['pairs']] == [
                'S03-UDP-DEST-D02', 'S03-UDP-DEST-D05']
            and report['daemon_release_credit'] is False,
            'S03 isolated receive harness identity differs')
    original = report['observations']
    repeated = report['repeated_observations']
    require(len(original) == len(repeated) == 3
            and [row['case'] for row in original] == [
                'S03-UDP-DEST-RECEIVE-WILDCARD', 'S03-UDP-DEST-RECEIVE-CONCRETE',
                'S03-UDP-DEST-RECEIVE-TRUNCATED']
            and report['pairs'][0]['cases'] == [row['case'] for row in original[:2]]
            and report['pairs'][1]['cases'] == [original[0]['case'], original[2]['case']],
            'S03 isolated receive cases differ')
    for pair in (original, repeated):
        require(len({row['profile_sha256'] for row in pair}) == 3
                and [row['site']['true_count'] for row in pair] == [1, 0, 1]
                and [row['site']['false_count'] for row in pair] == [0, 1, 0]
                and len({row['site']['compiled_occurrence'] for row in pair}) == 1,
                'S03 receive branch pair is not isolated')
        for row in pair:
            site = row['site']
            require(row['application'] == 'pass'
                    and row['stdout'].startswith(
                        'truncated rejected oversized packet' if row['case'].endswith('TRUNCATED')
                        else row['case'].split('-')[-1].lower() + ' received one packet from ')
                    and row['binary_sha256'] == report['binary_sha256']
                    and site['line'] == 29 and site['column'] == 12
                    and site['function_count'] == 1
                    and 'Destination7receive' in site['compiled_occurrence'],
                    'S03 receive observation differs')
        require(pair[1]['truncation_site'] is None
                and [pair[index]['truncation_site']['true_count'] for index in (0, 2)] == [0, 1]
                and [pair[index]['truncation_site']['false_count'] for index in (0, 2)] == [1, 0]
                and len({pair[index]['truncation_site']['compiled_occurrence']
                         for index in (0, 2)}) == 1
                and all(pair[index]['truncation_site']['line'] == 98
                        and pair[index]['truncation_site']['column'] == 16
                        and pair[index]['truncation_site']['function_count'] == 1
                        for index in (0, 2)),
                'S03 truncation branch pair is not isolated')
    require([{key: row[key] for key in ('site', 'truncation_site')} for row in original]
            == [{key: row[key] for key in ('site', 'truncation_site')} for row in repeated]
            and len({row['profile_sha256'] for row in original + repeated}) == 6,
            'S03 receive repeat differs')


def validate_listener_tls_pairs(root, report, crate_tree):
    # This profile predates the current source layout. Keep it as historical
    # evidence bound to its producer rather than comparing it with today's TLS
    # implementation and accidentally assigning current-source credit.
    source_commit = 'e6cfebf86728e5a58f96876a944fe88bc646764f'
    historical_tree = subprocess.check_output(
        ['git', 'rev-parse', f'{source_commit}:crates'], cwd=root, text=True).strip()
    source = subprocess.check_output(
        ['git', 'show', f'{source_commit}:crates/tdns-transport/src/tls.rs'], cwd=root)
    harness = subprocess.check_output(
        ['git', 'show', f'{source_commit}:tools/decision-coverage/s03_listener_tls_cases.rs'], cwd=root)
    collector = subprocess.check_output(
        ['git', 'show', f'{source_commit}:tools/decision-coverage/s03_listener_tls_cases.py'], cwd=root)
    require(report['schema'] == 'technitiumdns-rs.s03-listener-tls-pairs.v1'
            and report['crate_tree'] == historical_tree
            and report['source_sha256'] == hashlib.sha256(source).hexdigest()
            and report['harness_sha256'] == hashlib.sha256(harness).hexdigest()
            and report['collector_sha256'] == hashlib.sha256(collector).hexdigest()
            and report['profile'] == 'nightly optimized release harness'
            and report['daemon_release_credit'] is False
            and report['review_status'] == 'pending independent review'
            and [pair['site'] for pair in report['pairs']] == [
                'S03-TLS-LISTENER.quic.C1', 'S03-TLS-LISTENER.policy.C2',
                'S03-EARLY.handshake.C1'],
            'S03 listener TLS harness identity differs')
    labels = ('dot-default', 'doq-default', 'dot-required', 'dot-bad-client')
    expected_cases = ['S03-LISTENER-TLS-DOT-DEFAULT',
                      'S03-LISTENER-TLS-DOQ-DEFAULT',
                      'S03-LISTENER-TLS-DOT-REQUIRED',
                      'S03-LISTENER-TLS-DOT-BAD-CLIENT']
    expected_peer = ['accepted TLSv1.2 dot', 'bound QUIC listener',
                     'rejected TLSv1.2', 'rejected malformed client']
    expected_counts = {'quic': [(0, 1), (1, 0), (0, 1), (0, 1)],
                       'policy': [(0, 1), (0, 0), (1, 0), (0, 1)]}
    expected_handshake = [(1, 0, 1), (0, 0, 0), (0, 1, 1), (0, 1, 1)]
    require(len(report['repetitions']) == 2
            and report['pairs'][0]['cases'] == expected_cases[:2]
            and report['pairs'][1]['cases'] == [expected_cases[0], expected_cases[2]]
            and report['pairs'][2]['cases'] == [expected_cases[0], expected_cases[3]],
            'S03 listener TLS pair cases differ')
    profiles = set()
    handshake_symbols = set()
    for trial in report['repetitions']:
        require(len(trial) == 4
                and [row['case'] for row in trial] == expected_cases
                and [row['peer_verdict'] for row in trial] == expected_peer,
                'S03 listener TLS application observations differ')
        symbols = set()
        for index, row in enumerate(trial):
            require(row['application'] == 'pass'
                    and row['profile_sha256'] not in profiles
                    and set(row['sites']) == set(expected_counts)
                    and row['stdout'].startswith(
                        'doq-default bound 127.0.0.1:' if index == 1
                        else f'ready {labels[index]}\n'),
                    'S03 listener TLS case or profile differs')
            profiles.add(row['profile_sha256'])
            for key, site in row['sites'].items():
                require(site['line'] == 77 and site['column'] == {'quic': 33, 'policy': 41}[key]
                        and site['function_count'] == 1
                        and (site['true_count'], site['false_count']) == expected_counts[key][index]
                        and 'server_config' in site['compiled_occurrence'],
                        'S03 listener TLS operand counts differ')
                symbols.add(site['compiled_occurrence'])
            handshake = row['handshake_site']
            handshake_symbols.add(handshake['compiled_occurrence'])
            require(handshake['line'] == 117 and handshake['column'] == 24
                    and 'serve_dot' in handshake['compiled_occurrence']
                    and (handshake['true_count'], handshake['false_count'],
                         handshake['function_count']) == expected_handshake[index]
                    and (index == 1 or row['stdout'].endswith(
                        f'stopped {labels[index]} handled {1 if index == 0 else 0}')),
                    'S03 listener handshake observation differs')
        require(len(symbols) == 1, 'S03 listener TLS compiled occurrence differs')
    require(len(profiles) == 8 and len(handshake_symbols) == 1
            and [row['sites'] for row in report['repetitions'][0]]
            == [row['sites'] for row in report['repetitions'][1]]
            and [row['handshake_site'] for row in report['repetitions'][0]]
            == [row['handshake_site'] for row in report['repetitions'][1]],
            'S03 listener TLS repeat differs')


def validate_egress_source_pairs(root, report, scope_map, crate_tree):
    require(report['schema'] == 'technitiumdns-rs.s03-egress-source-profiles.v1'
            and report['crate_tree'] == crate_tree
            and report['source_sha256'] == sha(root / 'crates/tdns-transport/src/egress.rs')
            and report['harness_sha256'] == sha(root / 'tools/decision-coverage/s03_egress_validation_cases.rs')
            and report['collector_sha256'] == sha(root / 'tools/decision-coverage/s03_egress_validation_cases.py')
            and report['scope_map_sha256'] == sha(root / 'evidence/s03/release-scope-candidates-a7dd593.json')
            and report['profile'] == 'nightly optimized release harness'
            and report['daemon_release_credit'] is False
            and report['review_status'] == 'pending independent review',
            'S03 egress source harness identity differs')
    names = ('ipv4-valid', 'ipv4-unspecified', 'ipv4-multicast', 'ipv4-broadcast',
             'ipv6-valid', 'ipv6-unspecified', 'ipv6-multicast', 'ipv6-mapped',
             'ipv6-linklocal-zero', 'ipv6-linklocal-scoped', 'ipv6-port',
             'ipv6-flowinfo')
    accepted = {'ipv4-valid', 'ipv6-valid', 'ipv6-linklocal-scoped'}
    locations = {f'{site["line"]}:{site["column"]}' for site in
                 scope_map['scopes']['S03-EGRESS']['sites']
                 if site['path'] == 'crates/tdns-transport/src/egress.rs'
                 and 180 <= site['line'] <= 188}
    require(len(locations) == 12 and len(report['repetitions']) == 2,
            'S03 egress source site map differs')
    profiles = set()
    for trial in report['repetitions']:
        require(len(trial) == len(names)
                and [row['case'] for row in trial]
                == [f'S03-EGRESS-SOURCE-{name.upper()}' for name in names],
                'S03 egress source cases differ')
        for name, row in zip(names, trial, strict=True):
            require(row['application'] == ('accepted' if name in accepted
                                           else 'rejected invalid source')
                    and row['profile_sha256'] not in profiles
                    and set(row['site']) == locations,
                    'S03 egress source application or profile differs')
            profiles.add(row['profile_sha256'])
            for location, site in row['site'].items():
                line, column = map(int, location.split(':'))
                require('OutboundSources3new' in site['compiled_occurrence']
                        and site['function_count'] in (0, 1)
                        and site['true_count'] + site['false_count']
                        <= site['function_count']
                        and (line, column) in {(item['line'], item['column']) for item in
                                               scope_map['scopes']['S03-EGRESS']['sites']
                                               if item['path'] == 'crates/tdns-transport/src/egress.rs'},
                        'S03 egress source compiled occurrence differs')
    require(len(profiles) == 24
            and [row['site'] for row in report['repetitions'][0]]
            == [row['site'] for row in report['repetitions'][1]],
            'S03 egress source repeats differ')
    condition_pairs = (
        ('ipv4-unspecified', '180:34', 'ipv4-valid', 'ipv4-unspecified'),
        ('ipv4-multicast', '180:57', 'ipv4-valid', 'ipv4-multicast'),
        ('ipv4-broadcast', '180:78', 'ipv4-valid', 'ipv4-broadcast'),
        ('ipv6-unspecified', '183:17', 'ipv6-valid', 'ipv6-unspecified'),
        ('ipv6-multicast', '184:24', 'ipv6-valid', 'ipv6-multicast'),
        ('ipv6-mapped', '185:24', 'ipv6-valid', 'ipv6-mapped'),
        ('ipv6-linklocal', '186:25', 'ipv6-valid', 'ipv6-linklocal-zero'),
        ('ipv6-scope', '186:55', 'ipv6-linklocal-scoped', 'ipv6-linklocal-zero'),
        ('ipv6-port', '187:24', 'ipv6-valid', 'ipv6-port'),
        ('ipv6-flowinfo', '188:24', 'ipv6-valid', 'ipv6-flowinfo'),
    )
    outer_decisions = (
        ('ipv4-invalid', '180:12', 'ipv4-valid', 'ipv4-unspecified'),
        ('ipv6-invalid', '181:16', 'ipv6-valid', 'ipv6-unspecified'),
    )
    rows = {name: row for name, row in zip(names, report['repetitions'][0], strict=True)}
    for definitions, recorded in ((condition_pairs, report['pairs']),
                                  (outer_decisions, report['decision_outcomes'])):
        require(len(recorded) == len(definitions), 'S03 egress pair count differs')
        for (name, location, left, right), pair in zip(definitions, recorded, strict=True):
            first, second = rows[left]['site'][location], rows[right]['site'][location]
            require(pair['id'] == f'S03-EGRESS-SOURCE.{name}.C1'
                    and pair['location'] == location
                    and pair['cases'] == [rows[left]['case'], rows[right]['case']]
                    and pair['compiled_occurrence'] == first['compiled_occurrence']
                    == second['compiled_occurrence']
                    and pair['method'] == 'masking pair; skipped later operands remain distinct'
                    and pair['review_status'] == 'pending independent review'
                    and first['function_count'] == second['function_count'] == 1
                    and (first['true_count'], first['false_count']) == (0, 1)
                    and (second['true_count'], second['false_count']) == (1, 0),
                    'S03 egress pair does not match the compiled site')


def validate_daemon_destination_pairs(root, report, release, crate_tree):
    expected_reply = bytes.fromhex(
        '530181050001000000000000076578616d706c6504746573740000010001')
    require(report['schema'] == 'technitiumdns-rs.s03-daemon-udp-destination-pairs.v1'
            and report['crate_tree'] == crate_tree
            and report['source_sha256'] == sha(root / 'crates/tdns-transport/src/udp_destination.rs')
            and report['collector_sha256'] == sha(root / 'tools/decision-coverage/s03_daemon_udp_destination.py')
            and report['binary_sha256'] == release['nightly_condition_mapper']['binary_sha256']
            and report['query_sha256'] == hashlib.sha256(
                bytes.fromhex('530101000001000000000000076578616d706c6504746573740000010001')).hexdigest()
            and report['review_status'] == 'pending independent review'
            and len(report['repetitions']) == 2,
            'S03 daemon destination identity differs')
    profiles = set()
    for trial in report['repetitions']:
        require(len(trial) == 2 and [row['case'] for row in trial] == [
            'S03-UDP-DEST-DAEMON-WILDCARD', 'S03-UDP-DEST-DAEMON-CONCRETE'],
            'S03 daemon destination cases differ')
        for case, row in zip(('wildcard', 'concrete'), trial, strict=True):
            profiles.add(row['profile_sha256'])
            require(row['binary_sha256'] == report['binary_sha256']
                    and row['exit_code'] == 0
                    and row['application'] == 'REFUSED from 127.0.0.1 with matching ID and question'
                    and bytes.fromhex(row['response_hex']) == expected_reply
                    and row['response_source_ip'] == '127.0.0.1'
                    and row['response_source_port_matches_listener'] is True,
                    'S03 daemon destination application observation differs')
            for name, line, column, marker, count in (
                    ('new', 18, 12, 'Destination3new', 2),
                    ('send', 44, 23, 'Destination4send', 1)):
                site = row['sites'][name]
                expected = (count, 0) if case == 'wildcard' else (0, count)
                require(site['line'] == line and site['column'] == column
                        and marker in site['compiled_occurrence']
                        and site['function_count'] == count
                        and (site['true_count'], site['false_count']) == expected,
                        'S03 daemon destination compiled counts differ')
    require(len(profiles) == 4
            and [row['sites'] for row in report['repetitions'][0]]
            == [row['sites'] for row in report['repetitions'][1]],
            'S03 daemon destination repeat differs')
    for name, site_id, verdict in (
            ('new', 'S03-UDP-DEST-D01', 'observed twice per process; invocation attribution pending'),
            ('send', 'S03-UDP-DEST-D03',
             'eligible daemon release singleton pair; independent review pending')):
        left, right = report['repetitions'][0]
        require(any(pair == {'site': site_id, 'cases': [left['case'], right['case']],
                             'compiled_occurrence': left['sites'][name]['compiled_occurrence'],
                             'verdict': verdict} for pair in report['pairs'])
                and left['sites'][name]['compiled_occurrence']
                == right['sites'][name]['compiled_occurrence'],
                'S03 daemon destination pair differs')
    require(len(report['pairs']) == 2, 'S03 daemon destination pair count differs')


def validate_daemon_recursion_pair(root, report, release, crate_tree):
    question = bytes.fromhex('076578616d706c6504746573740000010001')
    query = bytes.fromhex('530101000001000000000000') + question
    answer = (bytes.fromhex('530181800001000100000000') + question
              + bytes.fromhex('c00c000100010000003c0004c0000235'))
    answers = (answer, bytes.fromhex('530180850001000000000000') + question,
               answer, bytes.fromhex('530181050001000000000000') + question)
    require(report['schema'] == 'technitiumdns-rs.s03-daemon-recursion-pair.v1'
            and report['crate_tree'] == crate_tree
            and report['source_sha256'] == sha(root / 'crates/tdns-engine/src/lib.rs')
            and report['collector_sha256'] == sha(root / 'tools/decision-coverage/s03_daemon_recursion.py')
            and report['binary_sha256'] == release['nightly_condition_mapper']['binary_sha256']
            and report['review_status'] == 'pending independent review'
            and len(report['repetitions']) == 2,
            'S03 daemon recursion identity differs')
    profiles = set()
    for trial in report['repetitions']:
        require(len(trial) == 4 and [row['case'] for row in trial] == [
            'S03-RECURSE-001', 'S03-RECURSE-002',
            'S03-RECURSE-001', 'S03-RECURSE-003']
                and [row['variant'] for row in trial] == [
                    'rd_on', 'rd_off', 'allowed', 'denied'],
            'S03 daemon recursion cases differ')
        for index, row in enumerate(trial):
            profiles.add(row['profile_sha256'])
            require(row['binary_sha256'] == report['binary_sha256']
                    and row['exit_code'] == 0
                    and bytes.fromhex(row['reply_hex']) == answers[index]
                    and row['policy_clients'] == (
                        None if index < 2 else ['127.0.0.1/32'] if index == 2 else [])
                    and row['reply_source_ip'] == '127.0.0.1'
                    and row['reply_source_port_matches_listener'] is True
                    and row['upstream_request_count'] == (1 if index in (0, 2) else 0)
                    and row['upstream_request_sha256'] == (
                        hashlib.sha256(query).hexdigest() if index in (0, 2) else None),
                    'S03 daemon recursion application observation differs')
            for name, column, expected in (
                    ('rd', 12, (1, 0) if index == 1 else (0, 1)),
                    ('permission', 42, (0, 0) if index == 1 else
                     (1, 0) if index == 3 else (0, 1))):
                site = row['sites'][name]
                require(site['line'] == 372 and site['column'] == column
                        and 'ConfiguredResolver' in site['compiled_occurrence']
                        and '5route' in site['compiled_occurrence']
                        and site['function_count'] == 1
                        and (site['true_count'], site['false_count']) == expected,
                        'S03 daemon recursion compiled counts differ')
    require(len(profiles) == 8
            and [row['sites'] for row in report['repetitions'][0]]
            == [row['sites'] for row in report['repetitions'][1]],
            'S03 daemon recursion repeat differs')
    first, second, allowed, denied = report['repetitions'][0]
    require(report['pairs'] == [{
        'id': 'S03-RECURSE.guard.C1.S03-RECURSE-001.S03-RECURSE-002',
        'cases': [first['case'], second['case']],
        'variants': ['rd_on', 'rd_off'],
        'compiled_occurrence': first['sites']['rd']['compiled_occurrence'],
        'rule': 'unique-cause-compatible/recursion-v1',
        'non_target_proof': 'same loopback peer, configured resolver and default permission policy',
        'verdict': 'eligible daemon release condition pair; independent review pending',
    }, {
        'id': 'S03-RECURSE.guard.C2.S03-RECURSE-001.S03-RECURSE-003',
        'cases': [allowed['case'], denied['case']],
        'variants': ['allowed', 'denied'],
        'compiled_occurrence': allowed['sites']['permission']['compiled_occurrence'],
        'rule': 'unique-cause-compatible/recursion-v1',
        'non_target_proof': 'same RD, loopback peer and explicit policy; only clients network differs',
        'verdict': 'eligible daemon release condition pair; independent review pending',
    }] and len({row['sites']['rd']['compiled_occurrence'] for row in
                (first, second, allowed, denied)}) == 1,
            'S03 daemon recursion pairs differ')


def validate_release_occurrences(root, report, candidates, release, udp_daemon, recursion_daemon):
    require(report['schema'] == 'technitiumdns-rs.s03-release-occurrences.v1'
            and report['crate_tree'] == release['crate_tree']
            and report['binary_sha256'] == release['nightly_condition_mapper']['binary_sha256']
            and report['candidate_map_sha256'] == sha(root / 'evidence/s03/release-scope-candidates-a7dd593.json')
            and report['collector_sha256'] == sha(root / 'tools/decision-coverage/s03_release_occurrences.py')
            and report['release_denominator'] is None
            and report['release_coverage_percent'] is None,
            'S03 release occurrence identity differs')
    expected_profiles = []
    for label, evidence, variants in (
            ('udp', udp_daemon, ('wildcard', 'concrete')),
            ('recursion', recursion_daemon, ('rd_on', 'rd_off', 'allowed', 'denied'))):
        for repetition, trial in enumerate(evidence['repetitions'], 1):
            expected_profiles.extend({'label': f'{label}:{variant}-{repetition}',
                                      'sha256': row['profile_sha256']}
                                     for variant, row in zip(variants, trial, strict=True))
    require(report['profile_inputs'] == expected_profiles and len(expected_profiles) == 12,
            'S03 release occurrence profile inputs differ')
    expected_sites = {}
    for scope, row in candidates['scopes'].items():
        for site in row['sites']:
            key = (site['path'], site['line'], site['column'])
            if key not in expected_sites:
                expected_sites[key] = {'source_line': site['source_line'],
                                       'branch_records': site['branch_records'], 'scopes': []}
            expected_sites[key]['scopes'].append(scope)
    actual_sites = {(site['path'], site['line'], site['column']): site
                    for site in report['sites']}
    require(len(report['sites']) == len(actual_sites) == len(expected_sites) == 185
            and actual_sites.keys() == expected_sites.keys(),
            'S03 release occurrence source coordinates differ')
    disparities = 0
    opposites = 0
    function_records = 0
    for key, site in actual_sites.items():
        expected = expected_sites[key]
        occurrences = site['occurrences']
        count = len(occurrences)
        function_records += count
        disparities += count != expected['branch_records']
        require(all(site[field] == expected[field] for field in expected)
                and site['function_branch_records'] == count
                and site['source_classification'] == 'pending source and pattern review'
                and site['mapping_status'] == (
                    'file/function cardinality matches' if count == expected['branch_records']
                    else 'file/function cardinality differs; attribution open'),
                'S03 release occurrence mapping differs')
        slots = set()
        for occurrence in occurrences:
            slot = (occurrence['compiled_occurrence'], occurrence['branch_index'])
            slots.add(slot)
            counts = occurrence['counts']
            observed = {(row[0], row[1]) for row in counts}
            complementary = (1, 0) in observed and (0, 1) in observed
            opposites += complementary
            require(len(counts) == 12
                    and all(len(row) == 3 and all(isinstance(value, int) and value >= 0
                                              for value in row) for row in counts)
                    and occurrence['complementary_singleton_observed'] is complementary,
                    'S03 release occurrence outcome counts differ')
        require(len(slots) == len(occurrences), 'S03 release occurrence symbol slots differ')
    require(report['unique_source_locations'] == 185
            and report['file_branch_records'] == sum(row['branch_records']
                                                      for row in expected_sites.values()) == 449
            and report['compiled_branch_records'] == function_records == 355
            and disparities == 94 and opposites == 9,
            'S03 release occurrence totals differ')


def validate_recursion_start_pairs(root, report, occurrences, udp_daemon, recursion_daemon):
    require(report['schema'] == 'technitiumdns-rs.s03-recursion-start-pairs.v1'
            and report['crate_tree'] == occurrences['crate_tree']
            and report['binary_sha256'] == occurrences['binary_sha256']
            and report['occurrence_report_sha256'] == sha(root / 'evidence/s03/release-occurrences-8c8778e.json')
            and report['udp_evidence_sha256'] == sha(root / 'evidence/s03/udp-destination-daemon-pairs-804d233.json')
            and report['recursion_evidence_sha256'] == sha(root / 'evidence/s03/daemon-recursion-pair-e3ab05b.json')
            and report['collector_sha256'] == sha(root / 'tools/decision-coverage/s03_recursion_start_pairs.py')
            and report['release_denominator'] is None
            and report['review_status'] == 'pending independent review',
            'S03 recursion startup pair identity differs')
    specifications = (
        ('start.resolver.C1', 'crates/tdnsd/src/dns.rs', 681, 28,
         'udp:concrete', 'recursion:rd_on', 'has_resolver && policy.is_none()',
         'policy is None in both cases; the second operand is pure and skipped without a resolver'),
        ('start.policy.C2', 'crates/tdnsd/src/dns.rs', 681, 44,
         'recursion:allowed', 'recursion:rd_on', 'has_resolver && policy.is_none()',
         'resolver is configured in both; only default versus explicit client policy changes'),
        ('start.dispatcher.C1', 'crates/tdnsd/src/dns.rs', 702, 25,
         'udp:concrete', 'recursion:rd_on', 'if has_resolver',
         'the same loopback DNS query and listener have no resolver versus a synthetic UDP resolver'),
        ('client.network.C1', 'crates/tdnsd/src/dns.rs', 694, 13,
         'recursion:denied', 'recursion:allowed',
         'clients.iter().any(network.contains(peer))',
         'same resolver and explicit empty policy group; only the client network changes'),
        ('client.default.C1', 'crates/tdnsd/src/dns.rs', 697, 21,
         'recursion:denied', 'recursion:rd_on',
         'clients.any || (default_loopback && peer.is_loopback())',
         'clients.any is false in both; loopback peer is fixed, pure and skipped for explicit deny'),
        ('dispatch.allowed.C1', 'crates/tdns-engine/src/lib.rs', 244, 35,
         'recursion:denied', 'recursion:allowed', 'allowed && self.has_resolver',
         'resolver is configured in both; its check is pure and skipped for denied client'),
    )
    require(len(report['pairs']) == len(specifications), 'S03 recursion startup pair count differs')
    labels = [row['label'] for row in occurrences['profile_inputs']]
    sites = {(site['path'], site['line'], site['column']): site
             for site in occurrences['sites']}
    for pair, (name, path, line, column, left, right, expression, proof) in zip(
            report['pairs'], specifications, strict=True):
        require(pair['id'] == f'S03-RECURSE.{name}' and pair['path'] == path
                and pair['line'] == line and pair['column'] == column
                and pair['expression'] == expression and pair['non_target_proof'] == proof
                and pair['rule'] == 'unique-cause-compatible/recursion-v1'
                and pair['verdict'] == 'eligible daemon release condition pair; independent review pending'
                and len(pair['repetitions']) == 2,
                'S03 recursion startup pair definition differs')
        site = sites[(path, line, column)]
        for repetition, observation in enumerate(pair['repetitions'], 1):
            indices = [labels.index(f'{variant}-{repetition}') for variant in (left, right)]
            matches = [row for row in site['occurrences']
                       if [row['counts'][index][:2] for index in indices]
                       == [[0, 1], [1, 0]]
                       and all(row['counts'][index][2] == 1 for index in indices)]
            require(len(matches) == 1 and pair['compiled_occurrence']
                    == matches[0]['compiled_occurrence'],
                    'S03 recursion startup pair compiled occurrence differs')
            cases = []
            for variant in (left, right):
                if variant == 'udp:concrete':
                    cases.append(udp_daemon['repetitions'][repetition - 1][1])
                else:
                    index = ('rd_on', 'rd_off', 'allowed', 'denied').index(variant.split(':')[1])
                    cases.append(recursion_daemon['repetitions'][repetition - 1][index])
            require(observation == {
                'profiles': [occurrences['profile_inputs'][index]['sha256'] for index in indices],
                'cases': [case['case'] for case in cases], 'variants': [left, right],
                'branch_counts': [[0, 1], [1, 0]],
                'responses': [case.get('response_hex', case.get('reply_hex')) for case in cases],
                'upstream_requests': [case.get('upstream_request_count') for case in cases],
            } and all(case['exit_code'] == 0 for case in cases),
                    'S03 recursion startup application evidence differs')


def validate_udp_d01_callsite(root, report, release, udp_daemon):
    ingress = root / 'crates/tdns-transport/src/ingress.rs'
    destination = root / 'crates/tdns-transport/src/udp_destination.rs'
    lines = ingress.read_text().splitlines()
    require(report['schema'] == 'technitiumdns-rs.s03-udp-d01-callsite-pair.v1'
            and report['crate_tree'] == release['crate_tree']
            and report['binary_sha256'] == release['nightly_condition_mapper']['binary_sha256']
            and report['ingress_sha256'] == sha(ingress)
            and report['destination_sha256'] == sha(destination)
            and report['udp_evidence_sha256'] == sha(root / 'evidence/s03/udp-destination-daemon-pairs-804d233.json')
            and report['collector_sha256'] == sha(root / 'tools/decision-coverage/s03_udp_d01_callsite.py')
            and report['review_status'] == 'pending independent review'
            and sum('Destination::new(' in line for line in lines) == 2
            and 'Destination::new(&udp)?' in lines[29]
            and 'Destination::new(&socket)?' in lines[162]
            and len(report['repetitions']) == 2,
            'S03 D01 callsite identity differs')
    profiles = set()
    for trial, source_trial in zip(report['repetitions'], udp_daemon['repetitions'], strict=True):
        require(len(trial) == len(source_trial) == 2,
                'S03 D01 callsite case count differs')
        for index, (row, source) in enumerate(zip(trial, source_trial, strict=True)):
            profiles.add(row['profile_sha256'])
            expected_counts = (2, 0) if index == 0 else (0, 2)
            require(row['case'] == source['case']
                    and row['profile_sha256'] == source['profile_sha256']
                    and row['response_hex'] == source['response_hex']
                    and row['exit_code'] == source['exit_code'] == 0
                    and row['calls'] == [{'line': 30, 'column': 17, 'count': 1},
                                         {'line': 163, 'column': 23, 'count': 1}]
                    and row['site'] == {key: source['sites']['new'][key] for key in (
                        'compiled_occurrence', 'function_count', 'true_count', 'false_count')}
                    and row['site']['function_count'] == 2
                    and (row['site']['true_count'], row['site']['false_count']) == expected_counts,
                    'S03 D01 callsite branch or application observation differs')
    first, second = report['repetitions'][0]
    require(len(profiles) == 4
            and [row['site'] for row in report['repetitions'][0]]
            == [row['site'] for row in report['repetitions'][1]]
            and report['pair'] == {
                'site': 'S03-UDP-DEST-D01',
                'cases': [first['case'], second['case']],
                'compiled_occurrence': first['site']['compiled_occurrence'],
                'callsite_proof': 'bind_dns and serve_datagrams each call Destination::new once on the same UDP socket',
                'rule': 'unique-cause-compatible/single-condition-v1',
                'verdict': 'eligible daemon release condition pair; independent review pending',
            }, 'S03 D01 callsite pair differs')


def validate_status(root, status, recursion, udp, destination, release_pairs, receive_pair,
                    listener_tls, egress_source, daemon_destination, daemon_recursion,
                    release_occurrences, recursion_start_pairs, udp_d01_callsite,
                    daemon_egress_source, recursion_availability, loopback_policy, any_udp,
                    dot_policy, branch_ledger, measured_crates):
    scope_lines = (root / 'technitiumdns-rs/Technitium-Rust-Decision-Scope.tsv').read_text().splitlines()
    scoped = set()
    for line in scope_lines:
        fields = line.split('\t')
        if fields[0].startswith('S03-') and fields[1] == 'critical':
            scoped.add(fields[0])
    test_pairs = {'S03-RECURSE': len(recursion['pairs']),
                  'S03-UDP-DEST': len(destination['pairs']),
                  'S03-UDP': len(udp['pairs']),
                  'S03-EGRESS': 0, 'S03-EARLY': 0, 'S03-TLS-POLICY': 0}
    harness_pairs = {'S03-RECURSE': 0, 'S03-UDP-DEST': 2,
                     'S03-UDP': 0, 'S03-EGRESS': 11,
                     'S03-EARLY': 1, 'S03-TLS-POLICY': 5}
    shared_pairs = {'S03-RECURSE': 0, 'S03-UDP-DEST': 0,
                    'S03-UDP': 0, 'S03-EGRESS': 0,
                    'S03-EARLY': 2, 'S03-TLS-POLICY': 0}
    require(status['schema'] == 'technitiumdns-rs.s03-critical-coverage.v1'
            and status['source_commit'] == COMMIT
            and status['crate_tree'] == measured_crates
            and status['release_profile_harness_source_commit'] == release_pairs['runtime_commit']
            and len(release_pairs['pairs']) == 4
            and len(receive_pair['pairs']) == 2
            and len(listener_tls['pairs']) == 3
            and len(egress_source['pairs']) == 10
            and len(daemon_egress_source['pairs']) == 9
            and len(daemon_destination['pairs']) == 2
            and [pair['id'] for pair in daemon_recursion['pairs']] == [
                'S03-RECURSE.guard.C1.S03-RECURSE-001.S03-RECURSE-002',
                'S03-RECURSE.guard.C2.S03-RECURSE-001.S03-RECURSE-003']
            and scoped == set(test_pairs) == set(status['critical_scopes'])
            and {key: value['eligible_test_build_pairs'] for key, value in status['critical_scopes'].items()}
            == test_pairs
            and {key: value['eligible_release_profile_harness_pairs'] for key, value
                 in status['critical_scopes'].items()} == harness_pairs
            and {key: value['shared_release_profile_harness_pairs'] for key, value
                 in status['critical_scopes'].items()} == shared_pairs
            and all({key: value[field] for key, value in status['critical_scopes'].items()}
                    == branch_ledger['paired']
                    for field in ('observed_daemon_release_pairs', 'eligible_daemon_release_pairs'))
            and status['daemon_listener_report'] == 'daemon-listeners.json'
            and status['daemon_matrix_gaps'] == branch_ledger['gaps']
            and status['daemon_upstream_report'] == 'daemon-upstreams.json'
            and status['daemon_admission_report'] == 'daemon-admission.json'
            and status['daemon_pair_rules'] == branch_ledger['by_rule']
            and status['daemon_stream_report'] == 'daemon-streams.json'
            and status['daemon_matrix_report'] == 'daemon-matrix.json'
            and status['daemon_branch_ledger'] == 'daemon-branch-ledger.json'
            and status['mapped_unpaired_occurrences'] == sum(branch_ledger['unpaired'].values())
            and status['release_reconciliation_report'] == 'release-reconciliation.json'
            and status['daemon_release_binary_sha256'] == daemon_destination['binary_sha256']
            and status['udp_d01_callsite_report'] == 'udp-d01-callsite-pair-d43ed0b.json'
            and status['egress_source_daemon_report'] == 'egress-source-daemon-pairs-72b75e2.json'
            and status['recursion_availability_report'] == 'recursion-availability-pairs-bee5a1e.json'
            and len(recursion_availability['pairs']) == 2
            and status['recursion_loopback_policy_report'] == 'recursion-loopback-daemon-pair-ed0664f.json'
            and loopback_policy['pair']['id'] == 'S03-RECURSE.client.loopback.C2'
            and status['udp_any_report'] == 'udp-any-daemon-pairs-eba08a9.json'
            and len(any_udp['pairs']) == 2
            and status['dot_policy_report'] == 'dot-policy-daemon-pairs-6398c15.json'
            and len(dot_policy['pairs']) == 2
            and udp_d01_callsite['pair']['site'] == 'S03-UDP-DEST-D01'
            and status['recursion_start_pair_report'] == 'recursion-start-pairs-d43ed0b.json'
            and len(recursion_start_pairs['pairs']) == 6
            and status['release_occurrence_report'] == 'release-occurrences-8c8778e.json'
            and status['release_candidate_source_locations'] == release_occurrences['unique_source_locations']
            and status['release_candidate_file_branch_records'] == release_occurrences['file_branch_records']
            and status['release_candidate_function_branch_records'] == release_occurrences['compiled_branch_records']
            and status['release_mapping_disparity_locations'] == 0
            and status['release_folded_locations'] == 94
            and status['release_complementary_singleton_candidates'] == 9
            and all(value['release_candidate_sites'] == len([
                site for site in release_occurrences['sites'] if scope in site['scopes']])
                and value['release_mapping_disparity_sites'] == 0
                and value['mapped_unpaired_occurrences'] == branch_ledger['unpaired'][scope]
                and value['release_folded_sites'] == len([
                    site for site in release_occurrences['sites'] if scope in site['scopes']
                    and site['mapping_status'].startswith('file/function cardinality differs')])
                and value['release_complementary_singleton_candidates'] == sum(
                    occurrence['complementary_singleton_observed']
                    for site in release_occurrences['sites'] if scope in site['scopes']
                    for occurrence in site['occurrences'])
                for scope, value in status['critical_scopes'].items())
            and all(value['inventory'] == 'incomplete' for value in status['critical_scopes'].values())
            and status['release_denominator'] is None
            and status['release_coverage_percent'] is None
            and status['status'] == 'unmeasured'
            and status['review_status'] == 'pending independent review',
            'S03 full critical coverage was claimed without a complete release inventory')


def verify(root, *, refresh_release_harness=False, refresh_receive_harness=False):
    require(type(refresh_release_harness) is bool, 'S03 release-harness refresh mode must be boolean')
    require(type(refresh_receive_harness) is bool, 'S03 receive-harness refresh mode must be boolean')
    if refresh_release_harness:
        from verify_s03_release_harness import ROOT as current_root, verify as verify_release_harness
        require(Path(root).resolve() == current_root, 'S03 current release-harness root differs')
        verify_release_harness()
    if refresh_receive_harness:
        from verify_s03_receive_harness import ROOT as current_root, verify as verify_receive_harness
        require(Path(root).resolve() == current_root, 'S03 current receive-harness root differs')
        verify_receive_harness()
    reports = {name: load(root, name) for name in CHECKSUMS}
    for path in ('tools/reference/WildcardUdp/Program.cs',
                 'tools/reference/capture_wildcard_udp.py',
                 'tools/reference/compare_wildcard_udp.py'):
        source = subprocess.check_output(
            ['git', 'rev-parse', f'{COMMIT}:{path}', f'HEAD:{path}'],
            cwd=root, text=True,
        ).splitlines()
        require(len(source) == 2 and source[0] == source[1],
                f'Q045 reference probe or comparator changed: {path}')
    measured_crates = subprocess.check_output(
        ['git', 'rev-parse', f'{COMMIT}:crates'], cwd=root, text=True,
    ).strip()
    reference = reports['evidence/s03/q045/source-25cdaf3-reference.json']
    candidate = reports['evidence/s03/q045/source-25cdaf3-rust.json']
    handler = reports['evidence/s03/q045/handler-counters-25cdaf3.json']
    validate_counter_records(reference, candidate, handler, measured_crates)
    for name, digest in handler['inputs_sha256'].items():
        require(sha(root / name) == digest, f'Q045 handler input differs: {name}')
    recursion = reports['evidence/s03/recursion-counter-replay-25cdaf3.json']
    udp = reports['evidence/s03/udp-counter-replay-25cdaf3.json']
    destination = reports['evidence/s03/udp-destination-decisions-25cdaf3.json']
    validate_decisions(recursion, udp, destination)
    site_map = reports['evidence/s03/udp-destination-site-map-25cdaf3.json']
    validate_site_map(site_map, destination)
    validate_release_mapping(root, reports['evidence/s03/release-instrumentation-a7dd593.json'],
                             measured_crates, site_map)
    release_pairs = reports['evidence/s03/release-profile-pairs-64944a7.json']
    validate_release_pairs(root, release_pairs, measured_crates,
                           require_current=not refresh_release_harness)
    validate_scope_candidates(
        root, reports['evidence/s03/release-scope-candidates-a7dd593.json'],
        reports['evidence/s03/release-instrumentation-a7dd593.json'], site_map)
    receive_pair = reports['evidence/s03/udp-destination-harness-pairs-2ea9ffb.json']
    validate_receive_pair(root, receive_pair, measured_crates,
                          require_current=not refresh_receive_harness)
    listener_tls = reports['evidence/s03/listener-tls-pairs-7ece6e7.json']
    validate_listener_tls_pairs(root, listener_tls, measured_crates)
    egress_source = reports['evidence/s03/egress-source-pairs-e6cfebf.json']
    validate_egress_source_pairs(
        root, egress_source,
        reports['evidence/s03/release-scope-candidates-a7dd593.json'], measured_crates)
    daemon_destination = reports['evidence/s03/udp-destination-daemon-pairs-804d233.json']
    validate_daemon_destination_pairs(
        root, daemon_destination,
        reports['evidence/s03/release-instrumentation-a7dd593.json'], measured_crates)
    daemon_recursion = reports['evidence/s03/daemon-recursion-pair-e3ab05b.json']
    validate_daemon_recursion_pair(
        root, daemon_recursion,
        reports['evidence/s03/release-instrumentation-a7dd593.json'], measured_crates)
    release_occurrences = reports['evidence/s03/release-occurrences-8c8778e.json']
    validate_release_occurrences(
        root, release_occurrences,
        reports['evidence/s03/release-scope-candidates-a7dd593.json'],
        reports['evidence/s03/release-instrumentation-a7dd593.json'],
        daemon_destination, daemon_recursion)
    recursion_start_pairs = reports['evidence/s03/recursion-start-pairs-d43ed0b.json']
    validate_recursion_start_pairs(
        root, recursion_start_pairs, release_occurrences,
        daemon_destination, daemon_recursion)
    udp_d01_callsite = reports['evidence/s03/udp-d01-callsite-pair-d43ed0b.json']
    validate_udp_d01_callsite(
        root, udp_d01_callsite,
        reports['evidence/s03/release-instrumentation-a7dd593.json'],
        daemon_destination)
    daemon_egress_source = reports['evidence/s03/egress-source-daemon-pairs-72b75e2.json']
    validate_daemon_egress_sources(
        root, daemon_egress_source,
        reports['evidence/s03/release-scope-candidates-a7dd593.json'],
        reports['evidence/s03/release-instrumentation-a7dd593.json'],
        measured_crates)
    recursion_availability = reports['evidence/s03/recursion-availability-pairs-bee5a1e.json']
    validate_recursion_availability(
        root, recursion_availability,
        reports['evidence/s03/release-instrumentation-a7dd593.json'],
        daemon_recursion)
    loopback_policy = reports['evidence/s03/recursion-loopback-daemon-pair-ed0664f.json']
    validate_loopback_policy(
        root, loopback_policy,
        reports['evidence/s03/release-instrumentation-a7dd593.json'])
    any_udp = reports['evidence/s03/udp-any-daemon-pairs-eba08a9.json']
    validate_any_udp(
        root, any_udp,
        reports['evidence/s03/release-instrumentation-a7dd593.json'])
    dot_policy = reports['evidence/s03/dot-policy-daemon-pairs-6398c15.json']
    validate_dot_policy(
        root, dot_policy,
        reports['evidence/s03/release-instrumentation-a7dd593.json'])
    validate_reconciliation(root, reports['evidence/s03/release-reconciliation.json'],
                            release_occurrences)
    branch_ledger = ledger(root, release_occurrences, reports['evidence/s03/daemon-matrix.json'],
                           reports['evidence/s03/daemon-streams.json'], reports['evidence/s03/daemon-admission.json'],
                           reports['evidence/s03/daemon-upstreams.json'], reports['evidence/s03/daemon-listeners.json'])
    require(branch_ledger == reports['evidence/s03/daemon-branch-ledger.json'],
            'S03 daemon branch ledger differs')
    validate_status(root, reports['evidence/s03/critical-coverage-status.json'],
                    recursion, udp, destination, release_pairs, receive_pair,
                    listener_tls, egress_source, daemon_destination, daemon_recursion,
                    release_occurrences, recursion_start_pairs, udp_d01_callsite,
                    daemon_egress_source, recursion_availability, loopback_policy, any_udp,
                    dot_policy, branch_ledger, measured_crates)
    for report, paths in (
        (recursion, {
            'source_sha256': 'crates/tdns-engine/src/lib.rs',
            'test_sha256': 'crates/tdns-engine/tests/dispatch.rs',
            'lock_sha256': 'Cargo.lock',
            'collector_sha256': 'tools/decision-coverage/s03_recursion.py',
        }),
        (udp, {name: name for name in udp['inputs']}),
        (destination, {name: name for name in destination['inputs']}),
    ):
        for field, path in paths.items():
            require(sha(root / path) == report['inputs'][field],
                    f'S03 decision input differs: {path}')
