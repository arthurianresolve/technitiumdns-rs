"""Offline cross-checks for the S01 tool probe and S02 reference and branch records."""

from collections import defaultdict
import hashlib
import json
import re

from archived_s03_fixture import archived_root
from compare_policy_lists import require
from check_config_header import compare as compare_header
from observe_feed_status import validate as validate_feed_status
from compare_resolver_validation import same_record
from reviewed_evidence import verify_group


ARTIFACTS = (
    'evidence/s00/current/rebuild.json', 'evidence/s01/current/linux-package.json',
    'evidence/s01/current/decision-probe.json', 'evidence/s02/current/decisions.json',
    'tools/reference/ConfigHeader/Program.cs', 'tools/reference/ConfigHeader/ConfigHeader.csproj',
    'tools/reference/ConfigHeader/packages.lock.json', 'tools/reference/capture_config_header.sh',
    'tools/reference/check_config_header.py', 'evidence/s02/config-header/decisions.json',
    'evidence/s04/feed-status/daemon.json',
    'tools/decision-coverage/cases.tsv', 'tools/decision-coverage/probe.rs',
    'tools/decision-coverage/inspect_report.py', 'tools/decision-coverage/s02.py',
    'evidence/s01/decision-probe.json', 'evidence/s02/decisions.json',
    'evidence/s02/ttl/reference.json', 'evidence/s02/ttl/boundary-inputs.jsonl',
    'evidence/s02/ttl/boundary-expected.jsonl', 'evidence/s02/private-records/reference.json',
    'evidence/s02/private-records/records.tsv', 'evidence/s02/legacy-zone/reference.json',
    'evidence/s02/legacy-zone/zones.tsv',
)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_probe(root, report):
    source = root / 'tools/decision-coverage/probe.rs'
    require(report['source_sha256'] == sha(source), 'S01 probe changed')
    expected = {}
    for line in source.with_name('cases.tsv').read_text().splitlines():
        name, a, b, c, outcome, path = line.split()
        case = f'{name}-{a}{b}{c}'
        require(case not in expected, 'duplicate probe ID')
        expected[case] = dict(expected_outcome=outcome, llvm_mcdc_records=0,
                              verified_branch_path=None if path == 'unsupported' else path)
    require(len(expected) == 18 and same_record(report['cases'], expected), 'S01 probe paths or outcomes differ')


def branch(line, counts, calls=1):
    return dict(line=line, true=counts[0], false=counts[1], function_calls=calls)


def expected_decisions(root):
    seeds = root / 'technitiumdns-rs/Technitium-Rust-TTL-Inputs.jsonl'
    results = root / 'evidence/s00/review-2026-12-15/ttl-expected.jsonl'
    inputs = {r['id']: r['input'] for r in map(json.loads, seeds.read_text().splitlines())}
    outputs = {r['id']: r.get('text') for r in map(json.loads, results.read_text().splitlines())}
    # Resolve each guard in the source under test. The report cannot choose its lines.
    ttl = (root / 'crates/tdns-wire/src/ttl.rs').read_text().splitlines()
    zero_line, = (i for i, line in enumerate(ttl, 1) if line.strip() == 'if seconds == 0 {')
    unit_line, = (i for i, line in enumerate(ttl, 1) if line.strip() == 'if seconds >= size {')
    for number, zero, unit in [('015', (1, 0), (0, 0)), ('018', (0, 1), (1, 4)), ('019', (0, 1), (2, 3))]:
        case = f'S02-TTL-{number}'
        yield case, 'format', str(inputs[case]), outputs[case], dict(zero=branch(zero_line, zero), unit=branch(unit_line, unit))
    envelopes = [
        ('445a0201000000', 'v2', 'F-TF'), ('445a0202000000', 'budget-2', 'F-TT'),
        ('445a0200000000', 'count-0', 'F-F-'), ('445a02', 'truncated', 'F---'),
        ('5a5a0201000000', 'magic', 'T---'), ('445a030101000000', 'v3', 'F-TF'),
        ('445a040e', 'v4', 'FF--'), ('445a040f', 'info-15', 'FT--'),
        ('445a0400', 'info-0', 'FT--'), ('445a05', 'envelope-5', 'F---'),
    ]
    for n, (value, outcome, path) in enumerate(envelopes, 1):
        counts = [{'T': (1, 0), 'F': (0, 1), '-': (0, 0)}[direction] for direction in path]
        calls = int(n in (1, 2, 3, 4, 6))
        yield f'S02-DZ-PROBE-{n:02}', 'zone', value, outcome, dict(
            magic=branch(61, counts[0]), info_version=branch(83, counts[1]),
            count_valid=branch(103, counts[2], calls), record_budget=branch(106, counts[3], calls))


def verify_decisions(root, report):
    sources = ('tools/decision-coverage/s02.rs', 'crates/tdns-wire/src/ttl.rs',
               'crates/tdns-legacy/src/envelope.rs', 'technitiumdns-rs/Technitium-Rust-TTL-Inputs.jsonl',
               'evidence/s00/review-2026-12-15/ttl-expected.jsonl')
    require(report['source_sha256'] == {p: sha(root / p) for p in sources}, 'S02 measurement inputs changed')
    cases = report['cases']
    require(len(cases) == 13, 'S02 decision case count differs')
    profiles = defaultdict(list)
    for case, op, value, outcome, branches in expected_decisions(root):
        row = dict(cases[case])
        digest = row.pop('profile_sha256')
        require(re.fullmatch('[0-9a-f]{64}', digest), 'invalid S02 profile identity')
        profiles[digest].append(case)
        expected = dict(operation=op, input=value, ordinary=outcome, instrumented=outcome,
                        branches=branches, native_mcdc_count=0)
        require(same_record(row, expected), f'{case} outcome, call count or condition vector differs')
    # The upper and lower invalid info versions have identical merged counters.
    # Their distinct application verdicts are required. No independent pair is credited.
    require([ids for ids in profiles.values() if len(ids) > 1] == [['S02-DZ-PROBE-08', 'S02-DZ-PROBE-09']],
            'unexpected S02 profile alias')


def verify_fixtures(root):
    folder = root / 'evidence/s02'
    pinned = json.loads((root / 'evidence/s00/review-2026-12-15/reproduction.json').read_bytes())
    assembly = pinned['build_sha256']['TechnitiumLibrary.Net']
    boundary = folder / 'ttl'
    report = json.loads((boundary / 'reference.json').read_bytes())
    processes = report['processes']
    require(len(processes) == 2 and len({p['process_id'] for p in processes}) == 2
            and all(type(p['process_id']) is int and p['process_id'] > 0 and p['runner_checked'] is True
                    and p['ttl_library_sha256'] == assembly and p['culture'] == 'en-US' for p in processes),
            'S02 TTL capture identity differs')
    for name, key in [('inputs', 'seed_sha256'), ('expected', 'outcome_sha256')]:
        path = boundary / f'boundary-{name}.jsonl'
        ids = [json.loads(line)['id'] for line in path.read_text().splitlines()]
        require(sha(path) == report[key] and report['case_count'] == 26
                and ids == [f'S02-TTL-BOUND-{n:03}' for n in range(1, 27)], f'S02 TTL {name} differ')
    for directory, fixture, count in [('private-records', 'records.tsv', 6), ('legacy-zone', 'zones.tsv', 2)]:
        path = folder / directory / fixture
        manifest = json.loads(path.with_name('reference.json').read_bytes())
        rows = [line.split('\t') for line in path.read_text().splitlines()]
        require(sha(path) == manifest['reviewed_fixture_sha256'] and manifest['case_count'] == count
                and len(rows) == len({row[0] for row in rows}) == count
                and manifest['independent_processes'] == 2 and manifest['assembly_sha256'] == assembly
                and manifest['upstream'] == pinned['source']['TechnitiumLibrary']['commit']
                and (directory != 'legacy-zone' or manifest['server_commit'] == pinned['source']['DnsServer']['commit']),
                f'S02 {fixture} reference identity differs')


def verify_config(root, report):
    for path, digest in report['inputs'].items():
        require(sha(root / path) == digest, f'DC probe input changed: {path}')
    cases = report['cases']
    require(len({case['occurrence'] for case in cases.values()}) == 1, 'DC symbol differs')
    paths = ['T--', 'FT-', 'FFF', 'FFF', 'FFT', '---', 'F--', 'FFF', 'FFF']
    observed = []
    for n, (case, expected) in enumerate(zip(cases.values(), paths, strict=True), 1):
        vector = [{'T': [1, 0], 'F': [0, 1], '-': [0, 0]}[ch] for ch in expected]
        require(same_record(case['counts'], vector) and same_record(case['native_mcdc_records'], 0)
                and case['observed'].startswith(f'S02-CONFIG-{n:03}\t'), 'DC branch or case differs')
        observed.append(case['observed'])
    folder = root / 'evidence/s02/config-header'
    compare_header((folder / 'inputs.tsv').read_text(), (folder / 'reference.jsonl').read_text(), '\n'.join(observed))


def verify_rebuild(root, report, package, status):
    folder = root / 'evidence/s00'
    original = json.loads((folder / 'review-2026-12-15/reproduction.json').read_bytes())
    identities = dict(original['build_sha256'])
    runner = identities.pop('Runner')
    require(report['assembly_sha256'] == identities and report['source'] == original['source']
            and report['revision_control']['runner_sha256'] == runner and report['rebuilt'] == 6
            and report['assembly_control']['rejected'] is True and report['assembly_control']['before_capture'] is True
            and report['assembly_control']['stdout_bytes'] == 0, 'S00 rebuild or assembly control differs')
    require(report['inventories'] == {name: sha(folder / name) for name in ('licenses.json', 'sbom.cdx.json')},
            'S00 software inventory differs')
    expected = sha(folder / 'review-2026-12-15/ttl-expected.jsonl')
    comparison = report['comparison']
    require(comparison['matches'] == 24 and comparison['reference_sha256'] == comparison['observed_sha256'] == expected
            and len(comparison['controls']) == 4 and all(c['rejected'] is True for c in comparison['controls']),
            'S00 TTL controls differ')
    pids = set()
    for label, digest in [('ttl', expected), ('held_out_ttl', sha(root / 'evidence/s02/ttl/boundary-expected.jsonl'))]:
        require(len(report[label]) == 2, 'missing reference run')
        for row in report[label]:
            require(type(row['pid']) is int and row['pid'] > 0 and row['pid'] not in pids
                    and row['assembly_sha256'] == identities['TechnitiumLibrary.Net']
                    and row['output_sha256'] == digest and row['runner_checked'] is True
                    and row['culture'] == 'en-US' and row['runtime'] == '.NET 10.0.16', 'TTL reproduction differs')
            pids.add(row['pid'])
    for key, directory in [('run', 'private-records'), ('zone', 'legacy-zone')]:
        manifest = json.loads((root / 'evidence/s02' / directory / 'reference.json').read_bytes())
        require(report['private_captures'][key] == [manifest['raw_capture_sha256']] * 2,
                'S02 private capture differs')
    first, second = package['builds']
    require(first == second and first['daemon'] == status['binary_sha256'] and package['source'] == report['commit']
            and package['rust'] == '1.99.1', 'S01 two-build package identity differs')
    validate_feed_status(status)


def verify_foundation(root):
    verify_group(root, [root / name for name in ARTIFACTS], '54b9245122b80d6a8f80cd072f707388f03287577dfc1b3c18d3b23ea9a4678e', 'S01 and S02 reviewed inputs')
    verify_probe(root, json.loads((root / 'evidence/s01/decision-probe.json').read_bytes()))
    # Both original reports predate the cached-TTL rounding helper.
    for name in ('decisions.json', 'current/decisions.json'):
        verify_decisions(archived_root(), json.loads((root / 'evidence/s02' / name).read_bytes()))
    verify_fixtures(root)
    verify_config(root, json.loads((root / 'evidence/s02/config-header/decisions.json').read_bytes()))
    verify_probe(root, json.loads((root / 'evidence/s01/current/decision-probe.json').read_bytes()))
    current = root / 'evidence/s02/decisions-856e2d6f.json'
    verify_group(root, [current], 'b884d3a3db805f51891605e3c9a12c3d6e989a20d27fe1c2508bc2374e7fca53',
                 'S02 TTL and envelope refresh')
    verify_decisions(root, json.loads(current.read_bytes()))
    verify_rebuild(root, json.loads((root / 'evidence/s00/current/rebuild.json').read_bytes()),
                   json.loads((root / 'evidence/s01/current/linux-package.json').read_bytes()),
                   json.loads((root / 'evidence/s04/feed-status/daemon.json').read_bytes()))
