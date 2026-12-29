"""Build and audit packet-free forwarding-index comparison evidence."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

import capture_forwarding_index as capture
import compare_forwarding_index as compare
from compare_policy_lists import require
import evidence_parent as parent
import forwarding_index_case as case
import native_stock_build as stock
from runtime_source import SUPPORTED_SCHEMAS, validate_runtime_source

ROOT = case.ROOT
SELF = 'tools/reference/forwarding_index_evidence.py'
SOURCES = tuple(dict.fromkeys((SELF, *capture.SOURCES)))
ROLES = ('index', 'linear', 'observer')
PROFILES = [(role, suite, repeat) for role in ROLES
            for suite in (('selector', 'daemon') if role != 'observer' else ('daemon',))
            for repeat in ('a', 'b')]
LIMITS = dict(physical_transport='Udp', validation=False, tls_execution=False,
              dnssec_execution=False, performance_credit=False, accepted_mcdc_pairs=0,
              native_internal_callback_observations=None,
              integrated_acceptance=False, independent_review='pending')


def original_logs():
    return ([f'{role}-common-{repeat}.log' for role, repeat in (('legacy', 'a'), ('original', 'b'))] +
            [f'reflection-{Path(fixture).name}-{repeat}.log'
             for fixture in (*case.FIXTURES, 'index-current') for repeat in ('a', 'b')] +
            [f'original-index-current-{repeat}.log' for repeat in ('a', 'b')])


def sha_value(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()).hexdigest()


def committed(commit, path):
    return subprocess.check_output(['git', 'show', f'{commit}:{path}'], cwd=ROOT)


def source_manifest(commit, paths, *, current=False):
    # Keep the capture recipe independent of the archive reader.
    if not current:
        from committed_sources import source_digests
        return source_digests(ROOT, commit, paths)

    result = {path: hashlib.sha256(committed(commit, path)).hexdigest() for path in paths}
    require(all(case.sha(ROOT / path) == digest for path, digest in result.items()),
            'forwarding-index verification source is uncommitted or changed')
    return result


def validate_build(record, *, current=True):
    require(type(current) is bool, 'forwarding-index qualification mode must be boolean')
    require(type(record) is dict and type(record['runtime_source']) is dict and
            type(record['runtime_source'].get('schema')) is int and
            record['runtime_source']['schema'] in SUPPORTED_SCHEMAS and
            type(record['schema']) is int and record['schema'] == 1 and
            record['approval'] == 'pending independent review' and
            record['cargo_args'] == stock.CARGO_ARGS and record['environment'] == stock.BUILD_ENV and
            record['rustc'].startswith('rustc 1.99.1 '), 'forwarding-index build contract differs')
    commit = record['source_commit']
    require(record['source_sha256'] == capture.source(commit, record['parent']),
            'forwarding-index producer source manifest differs')
    validate_runtime_source(record['runtime_source'], ROOT, commit, require_current=current)
    stock.validate(record['stock'], require_current=current)
    require(compare.same(parent.load_build(ROOT, record['parent'], record['source_sha256'])['stock'], record['stock']),
            'forwarding-index stock parent differs')
    require(record['reference_pins'] == {r['assembly'].split(',')[0]: r['digest']
            for r in compare.provenance('NativeRoutes')['assemblies']}, 'forwarding-index reference pins differ')
    policy = committed(commit, case.POLICY).decode()
    require(record['prior_commit'] == subprocess.check_output(['git', 'rev-parse', case.PRIOR], cwd=ROOT, text=True).strip() and
            record['scanner'] == case.scanner_identity(policy),
            'forwarding-index prior scanner identity differs')
    builds = record['builds']
    require(set(builds) == {'legacy', 'original', 'reflection', *ROLES} and
            len({builds[role]['binary_sha256'] for role in ROLES}) == 3 and
            builds['index']['binary_sha256'] == record['stock']['binary_sha256'],
            'forwarding-index variants or stock executable differ')
    for role, transform in (('index', lambda s: s), ('linear', case.linear_source), ('observer', case.observer_source)):
        text = transform(policy)
        require(hashlib.sha256(text.encode()).hexdigest() == builds[role]['policy_sha256'],
                'forwarding-index policy overlay differs')


def comparable(rows):
    return [{k: v for k, v in row.items() if k != 'reference_internal_callbacks'} for row in rows]


def summarize(work):
    original = compare.originals(work)
    expected_selectors = [dict(fixture=fixture, **row) for fixture, rows in original['selectors'].items() for row in rows]
    expected_physical = comparable(original['physical'])
    actors = list(original['actors']); executions = []; daemons = []
    for role, suite, repeat in PROFILES:
        name = f'{role}-{suite}-{repeat}.log'
        actor, rows = compare.read_log(work / name, role)
        actors.append(actor)
        if suite == 'selector':
            require(compare.same(rows, expected_selectors), f'forwarding-index {role} selector differs from original')
            digest = sha_value(rows); daemon_pids = []
        else:
            normalized = compare.physical_rows(rows, original['selectors']['index-current'], role=role)
            require(compare.same(comparable(normalized), expected_physical),
                    f'forwarding-index {role} client replies or work differ from original')
            require(all(row['reference_internal_callbacks'] is None for row in normalized),
                    'forwarding-index unmeasured Rust callbacks replaced with zero')
            digest = sha_value(comparable(normalized)); daemon_pids = []
            for snapshot in ('setup', *case.inputs()['snapshots']):
                group = [r for r in rows if r['order'] == snapshot]
                pids = {r['daemon_pid'] for r in group}
                require(len(pids) == 1, 'forwarding-index configuration reused or changed its daemon')
                daemon_pids.append(pids.pop())
            require(len(set(daemon_pids)) == 17, 'forwarding-index configurations reused a daemon')
            daemons.extend(daemon_pids)
        executions.append(dict(role=role, suite=suite, repeat=repeat, execution=actor,
                               observations=len(rows), observations_sha256=digest, daemon_pids=daemon_pids,
                               raw_sha256=case.sha(work / name)))
    pids = [a['pid'] for a in actors] + daemons
    require(len(pids) == len(set(pids)) and len(actors) == 24 and len(daemons) == 102,
            'forwarding-index execution identities overlap or are incomplete')
    return dict(original=original, candidates=executions,
                original_raw_sha256={name: case.sha(work / name) for name in original_logs()},
                selector_sha256=sha_value(expected_selectors), physical_sha256=sha_value(expected_physical),
                upstream_do=dict(original=False, index=False, linear=False, observer=False,
                                 peer_queries_per_pass=385))


def audit_build(work, record):
    validate_build(record)
    require(json.loads((work / 'build-record.json').read_bytes()) == record, 'forwarding-index raw build record differs')
    paths = json.loads((work / 'paths.json').read_bytes())
    require(stock.audit(Path(paths['stock'])) == record['stock'], 'forwarding-index frozen stock audit differs')
    commit = record['source_commit']
    for role, project in (('legacy', 'NativeRoutes'), ('original', 'NativeRoutes'), ('reflection', 'Forwarding')):
        folder = work / role; metadata = record['builds'][role]
        program = committed(commit, f'tools/reference/{project}/Program.cs').decode()
        if role == 'original': program = case.original_source(program)
        require((folder / 'project/Program.cs').read_bytes() == program.encode() and
                case.sha(folder / 'project/Program.cs') == metadata['program_sha256'] and
                case.sha(folder / 'bin' / (project + '.dll')) == metadata['binary_sha256'] and
                case.sha(folder / 'build.log') == metadata['build_log_sha256'],
                'forwarding-index original executable, source or compiler log changed')
        log = (folder / 'build.log').read_text()
        require('Build succeeded.' in log and '0 Error(s)' in log, 'forwarding-index original build did not succeed')
        for file in capture.PROJECT_FILES[project]:
            if file != 'Program.cs':
                require((folder / 'project' / file).read_bytes() == committed(commit, f'tools/reference/{project}/{file}'),
                        'forwarding-index original project input changed')
        for assembly, digest in record['reference_pins'].items():
            require(case.sha(folder / 'bin' / (assembly + '.dll')) == digest,
                    'forwarding-index original loaded binary changed')
    for role in ROLES:
        folder = work / role; checkout = folder / 'checkout'; metadata = record['builds'][role]
        require(subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=checkout, text=True).strip() == commit,
                'forwarding-index private checkout revision changed')
        changed = subprocess.check_output(['git', 'diff', 'HEAD', '--name-only'], cwd=checkout, text=True).splitlines()
        require(changed == ([] if role == 'index' else [case.POLICY]),
                'forwarding-index private checkout has unrelated changes')
        untracked = subprocess.check_output(['git', 'ls-files', '--others', '--exclude-standard'], cwd=checkout, text=True).splitlines()
        probe = 'crates/tdns-policy/examples/forwarding_compare.rs'
        require(untracked == ([probe] if role != 'observer' else []), 'forwarding-index private checkout has unrecorded inputs')
        require(not subprocess.check_output(['git', 'ls-files', '--others', '--ignored', '--exclude-standard',
                '--', '.cargo'], cwd=checkout, text=True).strip(), 'forwarding-index ignored Cargo configuration present')
        require(case.sha(checkout / case.POLICY) == metadata['policy_sha256'], 'forwarding-index retained policy changed')
        for file, field in (('tdnsd', 'binary_sha256'), ('build.log', 'build_log_sha256'),
                            ('clean.log', 'clean_log_sha256'), ('artifacts.jsonl', 'artifact_sha256')):
            require(case.sha(folder / file) == metadata[field], 'forwarding-index retained native build artifact changed')
        stream = [json.loads(line) for line in (folder / 'artifacts.jsonl').read_text().splitlines()]
        require(stock.project_artifacts(stream, checkout) == metadata['project_artifacts'] and
                stream[-1] == dict(reason='build-finished', success=True), 'forwarding-index native compiler stream differs')
        require('Finished ' in (folder / 'build.log').read_text(), 'forwarding-index native build completion missing')
        if role != 'observer':
            require((checkout / probe).read_bytes() == committed(commit, case.PROBE), 'forwarding-index selector probe source changed')
            for file, field in (('selector', 'selector_sha256'), ('probe-build.log', 'probe_build_log_sha256'),
                                ('probe-artifacts.jsonl', 'probe_artifact_sha256')):
                require(case.sha(folder / file) == metadata[field], 'forwarding-index retained selector artifact changed')
            probe_stream = [json.loads(line) for line in (folder / 'probe-artifacts.jsonl').read_text().splitlines()]
            require(probe_stream[-1] == dict(reason='build-finished', success=True) and
                    any(r.get('reason') == 'compiler-artifact' and r['target']['name'] == 'forwarding_compare' and
                        r['fresh'] is False for r in probe_stream), 'forwarding-index selector compilation missing')


def audit_trials(work):
    configurations = {s['snapshot']: s['document'] for s in case.selector_wrapper(case.inputs())}
    for role, suite, repeat in PROFILES:
        if suite == 'selector':
            expected = [item for fixture in case.FIXTURES for item in case.selector_wrapper(
                json.loads((ROOT / (fixture + '-inputs.json')).read_bytes()), fixture)] + case.selector_wrapper(case.inputs())
            require(json.loads((work / f'{role}-selector-{repeat}.json').read_bytes()) == expected,
                    'forwarding-index retained selector input changed')
            continue
        folder = work / f'{role}-daemon-{repeat}'
        _, rows = compare.read_log(work / f'{role}-daemon-{repeat}.log', role)
        for snapshot in ('setup', *configurations):
            group = [row for row in rows if row['order'] == snapshot]
            config = None if snapshot == 'setup' else folder / (snapshot + '.json')
            if config:
                expected = json.dumps(configurations[snapshot], separators=(',', ':')) + '\n'
                require(config.read_text() == expected, 'forwarding-index retained daemon configuration differs')
            require(all(r['config_sha256'] == (None if config is None else case.sha(config)) and
                        r['stderr'] == snapshot + '.stderr' for r in group), 'forwarding-index trial configuration binding differs')
            lines = (folder / (snapshot + '.stderr')).read_text().splitlines()
            marker = 'synthetic-forwarding-index '
            require(all(line.startswith(marker) for line in lines), 'forwarding-index daemon emitted unexpected diagnostics')
            events = [json.loads(line[len(marker):]) for line in lines]
            require(events == [event for row in group for event in row.get('selections', [])],
                    'forwarding-index retained observer stream differs')


def validate(report, *, current=True):
    require(type(report) is dict and set(report) == {'schema', 'case', 'input_sha256', 'build', 'verification',
            'scope', 'observations', 'raw_build_sha256', 'collection_gate'} and type(report['schema']) is int and report['schema'] == 1 and
            report['case'] == 'S05-FORWARD-001' and compare.same(report['scope'], LIMITS),
            'forwarding-index report scope or schema differs')
    require(report['input_sha256'] == case.sha(ROOT / case.INPUT), 'forwarding-index input digest differs')
    validate_build(report['build'], current=current)
    verification = report['verification']
    require(verification['source_sha256'] == source_manifest(verification['commit'], SOURCES, current=current),
            'forwarding-index verification source differs')
    original = report['observations']['original']
    require(list(original['selectors']) == [*case.FIXTURES, 'index-current'] and
            [len(rows) for rows in original['selectors'].values()] == [50, 8, 14, 24, 384] and
            len(original['physical']) == 769 and len(original['actors']) == 14,
            'forwarding-index original observation schedule differs')
    for fixture, rows in original['selectors'].items():
        inputs = case.inputs() if fixture == 'index-current' else json.loads((ROOT / (fixture + '-inputs.json')).read_bytes())
        compare.selector_rows([dict(row, public_ecs=False) for row in rows], inputs)
        if fixture == 'index-current':
            compare.required_controls(rows)
        else:
            frozen = json.loads((ROOT / (fixture + '-reference.json')).read_bytes())
            require(rows == [{key: row[key] for key in compare.FIELDS} for row in frozen['observations']],
                    'forwarding-index retained original selector differs from frozen parent')
    selectors = [dict(fixture=fixture, **row) for fixture, rows in original['selectors'].items() for row in rows]
    observations = report['observations']
    require(set(observations['original_raw_sha256']) == set(original_logs()) and
            all(re.fullmatch('[a-f0-9]{64}', digest) is not None
                for digest in observations['original_raw_sha256'].values()) and
            re.fullmatch('[a-f0-9]{64}', report['raw_build_sha256']) is not None,
            'forwarding-index raw artifact manifest differs')
    require(observations['selector_sha256'] == sha_value(selectors) and
            observations['physical_sha256'] == sha_value(comparable(original['physical'])) and
            compare.same(observations['upstream_do'], dict(original=False, index=False, linear=False, observer=False, peer_queries_per_pass=385)),
            'forwarding-index observation digest or upstream DO contract differs')
    cases = list(case.cases())
    selections = {(row['snapshot'], row['id']): row for row in original['selectors']['index-current']}
    for ident, (row, (snapshot, query, phase)) in enumerate(zip(original['physical'], cases, strict=True), case.FIRST):
        selected = None if snapshot == 'setup' else selections[snapshot, query['id']]
        peer = 'fallback' if selected is None or selected['routes'] is None else case.PEERS[
            int(selected['routes'][0]['forwarder'].rsplit(':', 1)[1]) - 54161]
        require(type(row['id']) is int and row['id'] == ident and
                (row['snapshot'], row['query'], row['phase'], row['peer'], row['address']) ==
                (snapshot, query['id'], phase, peer, compare.ADDRESSES[peer]) and
                re.fullmatch('[a-f0-9]{64}', row['reply_sha256']) is not None and
                type(row['peer_queries']) is int and row['peer_queries'] == (1 if phase == 'cold' else 0) and
                type(row['reference_internal_callbacks']) is list,
                'forwarding-index physical baseline or internal-callback evidence differs')
        callbacks = row['reference_internal_callbacks']
        fallback = snapshot != 'setup' and selected['routes'] is None
        require(fallback or not callbacks, 'forwarding-index internal callback attached to a selected route')
        require(not fallback or phase != 'cold' or any(e['kind'] == 1 for e in callbacks),
                'forwarding-index cold fallthrough lost internal callback evidence')
    executions = observations['candidates']
    require([(r['role'], r['suite'], r['repeat']) for r in executions] == PROFILES,
            'forwarding-index candidate execution schedule differs')
    actors = list(original['actors']); daemons = []
    for row in executions:
        compare.execution(row['execution']); actors.append(row['execution'])
        selector = row['suite'] == 'selector'
        require(type(row['observations']) is int and row['observations'] == (480 if selector else 769) and
                row['observations_sha256'] == observations['selector_sha256' if selector else 'physical_sha256'] and
                re.fullmatch('[a-f0-9]{64}', row['raw_sha256']) is not None and
                len(row['daemon_pids']) == (0 if selector else 17) and
                all(type(pid) is int and pid > 0 for pid in row['daemon_pids']),
                'forwarding-index candidate observations or process identities differ')
        daemons.extend(row['daemon_pids'])
    for actor in original['actors']: compare.execution(actor)
    pids = [r['pid'] for r in actors] + daemons
    require(len(pids) == len(set(pids)), 'forwarding-index execution PID reused')
    gate = report['collection_gate']
    require(gate['producer_commit'] == report['build']['source_commit'] and gate['workers'] == 2 and
            gate['profiles'] == [list(p) for p in PROFILES] and gate['original_processes'] == 14 and
            gate['original_physical_rows'] == 769 and gate['original_selector_rows'] == 480 and
            gate['approval'] == 'pending independent review' and
            type(gate['completion']['exit_code']) is int and gate['completion']['exit_code'] == 0 and
            gate['completion']['logs'] == [f'{role}-{suite}-{repeat}.log' for role, suite, repeat in PROFILES] and
            gate['completion']['driver_sha256'] == gate['driver_sha256'] and
            gate['verification_source_sha256'] == capture.source(gate['verification_commit'], report['build']['parent']),
            'forwarding-index original-first collection gate differs')
    text = json.dumps(report)
    require(all(word not in text for word in ('query_hex', 'response_hex', '/home/', '/mnt/', 'private_key')),
            'forwarding-index public report contains raw packets or private paths')
    return len(executions)


def build_report(work, verification_commit=None):
    record = json.loads((work / 'build-record.json').read_bytes())
    audit_build(work, record); audit_trials(work)
    gate = json.loads((work / 'candidate-collection-v2.json').read_bytes())
    require(case.sha(work / 'candidate-driver-v2.py') == gate['driver_sha256'], 'forwarding-index collection driver changed')
    gate['completion'] = json.loads((work / 'candidate-completion.json').read_bytes())
    commit = verification_commit or subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    verification = dict(commit=commit, source_sha256=source_manifest(commit, SOURCES, current=True))
    report = dict(schema=1, case='S05-FORWARD-001', input_sha256=case.sha(ROOT / case.INPUT), build=record,
                  verification=verification, scope=LIMITS, observations=summarize(work),
                  raw_build_sha256=case.sha(work / 'build-record.json'),
                  collection_gate={k: v for k, v in gate.items() if k not in ('command', 'producer_relative_root')})
    validate(report)
    return report


def audit(work, report):
    require(compare.same(build_report(work, report['verification']['commit']), report),
            'forwarding-index report differs from retained raw artifacts')
    return validate(report)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    require((args.output is None) != (args.report is None), 'select report creation or raw audit')
    if args.output:
        require(not args.output.exists(), 'do not overwrite a forwarding-index report')
        report = build_report(args.work.resolve())
        args.output.write_text(json.dumps(report, indent=2) + '\n')
        print(validate(report), 'forwarding-index candidate runs compared; independent review pending.')
    else:
        print(audit(args.work.resolve(), json.loads(args.report.read_bytes())), 'forwarding-index raw candidate runs audited.')
