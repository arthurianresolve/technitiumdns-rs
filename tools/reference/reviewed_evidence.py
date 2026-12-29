"""Integrity checks for the reviewed, offline evidence sets."""
import hashlib
import json
import subprocess

from compare_policy_lists import require
from verify_policy_decisions import verify_policy_decisions
from archived_s03_fixture import archived_root
from verify_feed_decisions import validate as validate_feed_decisions, validate_current as validate_current_feed
from compare_resolver_validation import same_record
from compare_transport import EXPECTED as TRANSPORT_EXCHANGES
from verify_doq_qualification import DECISION_FILES, verify as verify_doq_qualification
from verify_s03_followup import CHECKSUMS as S03_CHECKSUMS, TOP_LEVEL as S03_FOLLOWUP, verify as verify_s03_followup


ARCHIVED_S05_RUNTIME = '23bea8491506a89e0a2f135f2fae78118318fb2b'
LATEST_PQ_REPLAY = 'bc8be5d9ee6c48f39754e20d1dfcfbe21bce0408'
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
    'udp-destination-daemon-current-3bec03e0.json': '243f7916e7165d589be84c922594ced0426ff7180fedfa0d5682b47c612a1ecd',
    'udp-destination-daemon-current-053a2893.json': '871c9334d6d4f6009029c87cdb0781a3dcfe27c0895eee5636d31d8d3e2ae7a7',
    'udp-destination-daemon-current.json': 'd87f1a388be329d7ac70ab9e4d53b562bfe2d9485795246e4d11bcb442668577',
    'canonical-peer-condition-pairs.json': '0e24c203e29b8fe242f52ca8a18770dd111be07c2fd891afc4e10f1096920088',
    'evidence-qualification-validation.json': '40ff0ba79ebbd9fe90efb02bdff9f9856234c306c92875639fab042725e9c4b6',
}


def verify_s03_supplements(root):
    from runtime_source import validate_runtime_source

    for name, digest in S03_SUPPLEMENTS.items():
        data = (root / 'evidence/s03' / name).read_bytes()
        require(hashlib.sha256(data).hexdigest() == digest, f'S03 supplement changed: {name}')
        record = json.loads(data)
        if name.startswith('udp-destination-daemon-current'):
            # The release campaign separately replays the retained binary and profiles.
            version = 1 if name == 'udp-destination-daemon-current-3bec03e0.json' else 2
            require(record['schema'] == f'technitiumdns-rs.s03-udp-destination-current-release.v{version}'
                    and len(record['observations']) == 4 and len(record['pairs']) == 6
                    and record['review_status'] == 'pending independent review',
                    'S03 destination release scope or review changed')
        elif name == 'canonical-peer-condition-pairs.json':
            require(record['scope'] == 'S03-UDP-DEST' and len(record['daemon_observations']) == 3
                    and len(record['daemon_pairs']) == 2 and record['daemon_release_credit'] is False,
                    'S03 canonical peer observations or credit differ')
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
    )
    for commit, digest in cohorts:
        folder = root / 'evidence/s04' / f'policy-{commit[:8]}'
        verify_group(root, sorted(folder.glob('*.json')), digest, f'S04 policy at {commit[:8]}')
    verify_policy_decisions(root, paths, [commit for commit, _ in cohorts])



def verify_s04_refresh(root, paths):
    verify_s04_policy(root, paths)
    feed = root / 'evidence/s04/feed-status/decisions.json'
    verify_group(root, [feed], '0acb59ed39f660446787cb4d4b443d50f7a4d11c21dc0462e94f3aa778a1b207', 'S04 daemon feed paths')
    validate_feed_decisions(archived_root(), json.loads(feed.read_bytes()))
    folder = feed.parent
    for revision, digest in (
            ('06127c1f', 'c8e9c7e818be9024f3a4fae211558b5a20bc006131271449ed45238c32c36ce3'),
            ('13a8b0b8', '811205a01797e4712e8658fd1ac7d0a273dfb8bf753b09de3ef688d541e91b8d'),
            ('d91aae8d', '51e8cf440ddcfe52616f3b35c5d39dfafe3af49d860d9b88b1c543d4824de364')):
        verify_group(root, [folder / f'decisions-{revision}.json'], digest, f'S04 feed at {revision}')
    verify_group(root, [folder / 'decisions-a7330b6f.json'],
                 'b7e95ea2694bbe25622f8deb1f372b6f8684cfe814c92c7072debccea2cd9535', 'S04 feed before Q046')
    previous = folder / 'decisions-68dc24e0.json'
    verify_group(root, [previous], 'de96151e95687e19aeb08dd84fb2b2ea7147ac3c56a46ec3cb7cd0cf91f10123', 'S04 feed refresh')
    pre_reload = folder / 'decisions-0ffdc971.json'
    verify_group(root, [pre_reload], 'bd3b5f2f27eadb1cbe3a710cd230a24d536a013f83fa2c6df34bad7db55006e4', 'S04 feed at 0ffdc971')
    pre_admission = folder / 'decisions-1029825c.json'
    verify_group(root, [pre_admission], 'a3708262be39efbef03a6aa3079e9d432d38d75f2866a352abe3fabac4dd7751', 'S04 feed at 1029825c')
    pre_descriptors = folder / 'decisions-7212323b.json'
    verify_group(root, [pre_descriptors], 'ba04a21f1ee7ab4951e336d78574694fb190a8e478165b1269175660639489b1', 'S04 feed at 7212323b')
    pre_pool = folder / 'decisions-2cb17e64.json'
    verify_group(root, [pre_pool], '4449b3f481dbb8c1cb5cb65d3434c07dd25686ee6031426a4d6843f4df9e1feb', 'S04 feed at 2cb17e64')
    pre_sockets = folder / 'decisions-c1ee97d7.json'
    verify_group(root, [pre_sockets], '682ef5b36a7153837209607a73baa8691441d1d3fa093fd4788f14a8fc4c2203', 'S04 feed at c1ee97d7')
    previous_runtime = folder / 'decisions-d6f56980.json'
    verify_group(root, [previous_runtime], 'df30a869d0fdfc5b1e98e234d594fda5c55f25dde7f6a113527b89af99b11af1', 'S04 feed at d6f56980')
    pre_schema_seven = folder / 'decisions-0679be00.json'
    verify_group(root, [pre_schema_seven], '9151ab8db4137e26ea16450ce8ced950ba04b56afef59790e5f6e1357ec0dc3a', 'S04 feed at 0679be00')
    pre_dnscrypt_report = folder / 'decisions-bc8be5d9.json'
    verify_group(root, [pre_dnscrypt_report], 'b1176a0d9c8ec299e209adbe2f914d76a8e4b322f81a1640a83daec657690723', 'S04 feed at bc8be5d9')
    pre_hybrid_index = folder / 'decisions-10f2e50c.json'
    verify_group(root, [pre_hybrid_index], '60be242366e4176c0ee4a92a75ebb6ab0f445f64b5f44c305ac15b9d79699585', 'S04 feed at 10f2e50c')
    pre_nsec3_docs = folder / 'decisions-dab34453.json'
    verify_group(root, [pre_nsec3_docs], 'bea273a3f95f7eac149c8e618a2e115cdd752194ae82ffc2986a3a265d289476', 'S04 feed at dab34453')
    pre_https_origin = folder / 'decisions-989de08f.json'
    verify_group(root, [pre_https_origin], 'e7243a5c9d283a24cd7b87f0208a2cdab969e958a152e1ca3f917defdc102356', 'S04 feed at 989de08f')
    current = folder / 'decisions-7664bbfc.json'
    verify_group(root, [current], '054eea57c0b967547eacfc7895227ef64eed86a4e42d1f010823a8db6258a2a5', 'S04 feed at 7664bbfc')
    validate_current_feed(root, json.loads(current.read_bytes()))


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
