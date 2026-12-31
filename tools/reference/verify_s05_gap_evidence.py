"""Verify cache state and integrated signed replay evidence against pinned sources."""

import ast
from collections import Counter
import gzip
import hashlib
import json
from pathlib import Path
import re
import subprocess

from cache_state_refresh import checker_report
from capture_s05_cache_evidence import ROOT, SUITES, validate_record, validate_suite, validate_wire
from committed_sources import source_digests
from reviewed_evidence import verify_group
import verify_forwarder_trials as forwarder
from compare_policy_lists import require
from compare_resolver_validation import same_record
from runtime_qualification import qualify_runtime_source as validate_runtime_source
from observe_s05_cache import validate_snapshots
from replay_udp_port_reuse import validate as validate_udp_reuse
from reproduce_s05_malformed_udp import CORRECTION, TEST_NAME, TEST_PATH
from reproduce_s05_incomplete_tc import CORRECTION as TC_CORRECTION, TEST_PATH as TC_TEST_PATH, TESTS as TC_TESTS


FOLDER = ROOT / 'evidence/s05/cache-state'
PRE_RESOURCE = ROOT / 'evidence/s05/cache-default-06127c1f'
PRE_LIFETIME = ROOT / 'evidence/s05/cache-default-608c18b5'
PRE_EXPIRY = ROOT / 'evidence/s05/cache-default-d91aae8d'
PRE_Q046 = ROOT / 'evidence/s05/cache-default-48af38e9'
PRE_Q046_SHA = 'c91e24a556ae6a8c03117854253d60973608b1f0b2a10c62d6c02e97cb096d67'
PRE_RETRY = ROOT / 'evidence/s05/cache-default-68dc24e0'
PRE_REFRESH = ROOT / 'evidence/s05/cache-default-68857437'
PRE_RELOAD = ROOT / 'evidence/s05/cache-default-0ffdc971'
PRE_ACCOUNTING = ROOT / 'evidence/s05/cache-default-c1ee97d7'
PRE_DOH_BODY = ROOT / 'evidence/s05/cache-default-bc8be5d9'
PRE_DNSCRYPT_OWNERSHIP = ROOT / 'evidence/s05/cache-default-6e772bdb'
PRE_PERSISTENCE = ROOT / 'evidence/s05/cache-default-97b09ef5'
PRE_NATIVE_QUIC = ROOT / 'evidence/s05/cache-default-83de0832'
PRE_INDEXED_CACHE = ROOT / 'evidence/s05/cache-default-b142287c'
PRE_C76_CACHE = ROOT / 'evidence/s05/cache-default-c76eb208'
CURRENT = ROOT / 'evidence/s05/cache-default-72b2ad10'
ARCHIVE_SHA = '61a47d0c9e137e6dcbe6f6a0d0c8bab98b7ea9961d55e017afe9fa538eacc2f4'
PRE_RESOURCE_SHA = 'af63c0750bc373cc53d398ce2d7f51447c03b97a7d3741816dd89bbaef47419c'
PRE_RETRY_SHA = 'd2ec369ae52aa48628299f2ec673a08b63d0da20ce0315985173080875fc34a8'
PRE_ACCOUNTING_SHA = '5ff535de8fe0c78d2ef8f2c2f15bd845821fb793c768f91fde7a5055605ea8a3'
PRE_DOH_BODY_SHA = 'a88d3a689e67b2ed861c33e176dd52cb8cf3c47e2252c16e36e3ea0ece85ba22'
PRE_DNSCRYPT_OWNERSHIP_SHA = '7d6e6798c080c6c97075ea83b1291634b39f95125575dfc3379b3f137b242808'
PRE_PERSISTENCE_SHA = '27e409bb63f2e62c5835ce4b54dcad3a7c5c017e4b1e5cafd89c9e597822a323'
PRE_NATIVE_QUIC_SHA = '8df15e50f432f25dba725d76fa34e704a01e8233e6c4fb45c1a7f86ed9992626'
PRE_INDEXED_CACHE_SHA = '4d8034229480542eb8a905ddc83474f626c474807679b2e41834f1d161b67294'
PRE_C76_CACHE_SHA = '0a026e46d4e99979e81602b3e76d26f339d82d5bb09b312b868ea5212ef49bcf'
CURRENT_SHA = '18d6bf1a70a3f892ef4a167c0d18849d262ba6734823c26809ec0311993fa662'
PRE_RELOAD_SHA = '37884c4f65627f480f351db440425f8a3364bccce416403f133c951dc897474b'
PRE_REFRESH_SHA = 'eba9b79dc993e343afac93f1e44e1461ff7ca68482df69e73d3e8984d07143f3'
PRE_EXPIRY_SHA = '4522249b190cc2deecd47a214b530f4df66ef346e024d2313a10011a47fd529a'
PRE_LIFETIME_SHA = '30b9c6f40372094d3b409918f8217f3ae42333d1b7c093197901dfa70ddecb13'


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def validate_integrated(record, *, require_current=True):
    baseline = json.loads((ROOT / 'evidence/s05/pq-dnssec-policy-68700e9.json').read_bytes())
    identities = {(row['daemon_binary_sha256'], row['peer_binary_sha256']) for row in baseline['runs']}
    require(len(identities) == 1, 'integrated replay build binding is ambiguous')
    validate_integrated_build(record, *identities.pop(), require_current=require_current)


INTEGRATED_SOURCES = {
    'tools/reference/replay_s05_integrated.py', 'tools/reference/replay_signed_routes.py',
    'tools/reference/replay_daemon_dnssec.py', 'tools/resolver-spike/Cargo.lock',
}
INTEGRATED_FIXTURES = {
    f'evidence/s05/resolver-{name}-{kind}.json'
    for name in ('iterative', 'validation', 'signed-stale', 'signed-stale-expiry',
                 'signed-stale-retry', 'signed-stale-aaaa')
    for kind in ('inputs', 'reference')
}


def validate_integrated_build(record, daemon_sha256, peer_sha256, *, require_current=True):
    """Check a replay against separately authenticated executable identities."""
    commit = record['source_commit']
    require(record['schema'] == 1 and record['case_ids'] ==
            ['S05-VALIDATION', 'S05-STALE-001', 'S05-STALE-002'], 'integrated replay identity differs')
    validate_runtime_source(record['runtime_source'], ROOT, commit, require_current=require_current)
    require(record['daemon_sha256'] == daemon_sha256 and record['peer_sha256'] == peer_sha256,
            'integrated replay binary lacks the recorded build binding')
    require(record['feature'] == 'tdns-resolver/fixture-roots' and
            record['target'] == 'x86_64-unknown-linux-gnu', 'integrated replay build differs')
    # Freeze the inventory independently of the submitted digests. A missing
    # source or a fixture moved into the source map must fail before batching.
    sources, fixtures = record.get('source_sha256'), record.get('fixtures_sha256')
    require(isinstance(sources, dict) and sources.keys() == INTEGRATED_SOURCES and
            isinstance(fixtures, dict) and fixtures.keys() == INTEGRATED_FIXTURES,
            'integrated replay source or fixture inventory differs')
    manifest = sources | fixtures
    committed = source_digests(ROOT, commit, manifest)
    for path, digest in manifest.items():
        # Historical peers retain the lockfile from their measured commit.
        archived_lock = not require_current and path == 'tools/resolver-spike/Cargo.lock'
        require(committed[path] == digest and (archived_lock or digest == sha(ROOT / path)),
                'integrated replay source or fixture differs ' + path)
    require(len(record['process_ids']) == len(set(record['process_ids'])) ==
            record['local_authority_controls'] == 47 and
            all(type(pid) is int and pid > 0 for pid in record['process_ids']),
            'integrated replay process or authority control missing')
    routes = []
    for mode, native in [('iterative', False), ('validation', False), ('tls', False),
                         ('https', False), ('tls', True), ('https', True)]:
        name = 'iterative' if mode == 'iterative' else 'validation'
        fixture = json.loads((ROOT / ('evidence/s05/resolver-' + name + '-reference.json')).read_bytes())
        routes.extend((mode, row['scenario'], row['validation'], native) for row in fixture['trials'])
    observed, stale, extra, differences = [], [], [], []
    for line in record['results']:
        if line.startswith('Paired daemon '):
            found = re.fullmatch(r'Paired daemon (\(.+\)) native (True|False) '
                                 r'checked cold/warm/CD/checked, requests (\d+) original (\d+)', line)
            require(found is not None, 'integrated route result malformed')
            mode, scenario, validating = ast.literal_eval(found[1])
            observed.append((mode, scenario, validating, found[2] == 'True'))
            require(int(found[3]) == ((11 if validating else 4) if mode == 'iterative'
                                     else (8 if validating else 1)),
                    'integrated route peer work changed')
        elif line.startswith('Pending RRSIG difference '):
            differences.append(line)
        elif line.startswith(('mixed ', 'mixed_bogus ', 'nodata ', 'bad_denial ')):
            extra.append(line.split()[0])
        else:
            found = re.fullmatch(r'(stale_\w+) (prime|first|next|next_cd) (\[.*\]) '
                                 r'(True|False) (\[.*\]) (\d+)', line)
            require(found is not None, 'integrated stale result malformed')
            stale.append((found[1], found[2]))
            require(ast.literal_eval(found[3]) == ([28, 46] if 'aaaa' in found[1] else [1, 46])
                    and found[4] == 'True', 'integrated stale signature or AD differs')
            require(int(found[6]) == (8 if found[2] == 'prime' else 10),
                    'integrated stale peer count changed')
    require(observed == routes and len(differences) == 32, 'integrated route coverage differs')
    require(extra == ['mixed', 'mixed_bogus', 'nodata', 'bad_denial'],
            'integrated proof controls missing')
    expected_stale = Counter({name: count for name, count in (
        ('stale_valid', 8), ('stale_bogus_early', 8), ('stale_bogus_late', 8),
        ('stale_signature_expiry', 4), ('stale_aaaa_valid', 4),
        ('stale_aaaa_bogus_early', 4), ('stale_aaaa_bogus_late', 4))})
    require(Counter(name for name, _ in stale) == expected_stale,
            'integrated stale case missing')
    require(Counter(phase for _, phase in stale) == Counter(dict.fromkeys(
        ('prime', 'first', 'next', 'next_cd'), 10)), 'integrated stale phase missing')


def validate_regression(record):
    require(record['schema'] == 1 and record['case'] == 'S05-SHARING-002' and
            record['deviation'] == 'S05-UDP-STALE-MALFORMED' and record['test'] == TEST_NAME and
            record['rustc'].startswith('rustc 1.99.1 '), 'UDP regression identity differs')
    source = subprocess.check_output(['git', 'show', record['source_commit'] +
                                      ':tools/reference/reproduce_s05_malformed_udp.py'], cwd=ROOT)
    require(record['collector_sha256'] == hashlib.sha256(source).hexdigest(),
            'UDP regression collector source differs')
    fixture = subprocess.check_output(['git', 'show', CORRECTION + ':' + TEST_PATH], cwd=ROOT)
    require(len(record['runs']) == 2, 'UDP regression comparison missing')
    for row, role, pin in zip(record['runs'], ('before', 'after'), (CORRECTION + '^', CORRECTION), strict=True):
        commit = subprocess.check_output(['git', 'rev-parse', pin], cwd=ROOT, text=True).strip()
        lock = subprocess.check_output(['git', 'show', commit + ':Cargo.lock'], cwd=ROOT)
        require(row['role'] == role and row['source_commit'] == commit and
                row['test_sha256'] == hashlib.sha256(fixture).hexdigest() and
                row['test_origin'] == CORRECTION and row['test_overlay'] is (role == 'before') and
                row['cargo_lock_sha256'] == hashlib.sha256(lock).hexdigest(),
                'UDP regression runtime or test binding differs')
        require(len(row['trials']) == 2 and [trial['repeat'] for trial in row['trials']] == ['a', 'b'],
                'UDP regression independent trial missing')
        for trial in row['trials']:
            require(trial['exit_code'] == (101 if role == 'before' else 0) and
                    trial['passed'] is (role == 'after') and
                    trial['assertion'] == 'lookup remains pending for 50 ms',
                    'UDP regression assertion result differs')
    require(record['runs'][0]['binary_sha256'] != record['runs'][1]['binary_sha256'],
            'UDP regression substituted one binary for both revisions')


def validate_tc_regression(record):
    commit = record['source_commit']
    source = subprocess.check_output(['git', 'show', commit +
        ':tools/reference/reproduce_s05_incomplete_tc.py'], cwd=ROOT)
    fixture = subprocess.check_output(['git', 'show', TC_CORRECTION + ':' + TC_TEST_PATH], cwd=ROOT)
    accept_line = next(index + 3 for index, line in enumerate(fixture.decode().splitlines())
                      if 'let (mut stream, _) = timeout(Duration::from_secs(1), tcp.accept())' in line)
    require(record['schema'] == 1 and record['case'] == 'S05-FORWARD-002' and
            record['deviation'] == 'S05-TC-INCOMPLETE' and record['rustc'].startswith('rustc 1.99.1 ')
            and record['collector_sha256'] == hashlib.sha256(source).hexdigest(),
            'TC regression identity or collector differs')
    require(record['failure_site'] == dict(path=TC_TEST_PATH, line=accept_line,
                                          operation='one-second TCP accept'), 'TC failure site differs')
    require(len(record['runs']) == 2, 'TC regression source comparison missing')
    for row, role, pin in zip(record['runs'], ('before', 'after'),
                              (TC_CORRECTION + '^', TC_CORRECTION), strict=True):
        expected_commit = subprocess.check_output(['git', 'rev-parse', pin], cwd=ROOT, text=True).strip()
        tree = subprocess.check_output(['git', 'rev-parse', expected_commit + ':crates'],
                                       cwd=ROOT, text=True).strip()
        lock = subprocess.check_output(['git', 'show', expected_commit + ':Cargo.lock'], cwd=ROOT)
        require(row['role'] == role and row['source_commit'] == expected_commit and row['crates_tree'] == tree
                and row['test_origin'] == TC_CORRECTION and row['test_overlay'] is (role == 'before') and
                row['test_sha256'] == hashlib.sha256(fixture).hexdigest() and
                row['cargo_lock_sha256'] == hashlib.sha256(lock).hexdigest(), 'TC regression source differs')
        require([(trial['test'], trial['repeat']) for trial in row['trials']] ==
                [(test, repeat) for test in TC_TESTS for repeat in ('a', 'b')], 'TC regression trial missing')
        for trial in row['trials']:
            failing = role == 'before' and trial['test'] == TC_TESTS[0]
            require(trial['exit_code'] == (101 if failing else 0) and trial['passed'] is (not failing)
                    and re.fullmatch('[a-f0-9]{64}', trial['log_sha256']), 'TC regression outcome differs')
    require(record['runs'][0]['binary_sha256'] != record['runs'][1]['binary_sha256'],
            'TC regression substituted one binary for both revisions')



def validate_default_build(build, binaries):
    """Bind default-feature captures to distinct, freshly compiled role images."""
    require(build['schema'] == 1 and build['features'] == [] and
            build['review_status'] == 'Independent review pending', 'default cache build scope differs')
    validate_runtime_source(build['runtime_source'], ROOT, build['source_commit'])
    expected = json.loads((forwarder.ARCHIVE / 'build.json').read_bytes())['stock']['project_artifacts']
    for role, profile in (('stock', 'release'), ('observer', 'dev')):
        item = build[role]
        require(item['profile'] == profile and item['features'] == [] and
                item['binary_sha256'] == binaries[role] and
                re.fullmatch('[a-f0-9]{64}', item['compiler_messages_sha256']) and
                same_record(item['project_artifacts'], expected),
                'default cache compiled role or feature identity differs')
    require(binaries['stock'] != binaries['observer'], 'default cache observer substituted for stock')


def default_cache_binary(variant, *, current):
    """Return a role-specific daemon hash from the pinned ordinary cache campaign."""
    require(type(current) is bool and variant in ('stock', 'observer'), 'invalid cache build selection')
    if current:
        verify_group(ROOT, sorted(CURRENT.glob('*.json*')), CURRENT_SHA, 'default cache and UDP reuse')
        records = json.loads(gzip.decompress((CURRENT / 'schedules.json.gz').read_bytes()))
        require([record['suite'] for record in records] == list(SUITES), 'cache build schedules differ')
        validate_runtime_source(records[0]['runtime_source'], ROOT, records[0]['source_commit'])
    else:
        verify_group(ROOT, sorted(FOLDER.glob('*.json')), ARCHIVE_SHA, 'historical cache and UDP evidence')
        records = [json.loads((FOLDER / 'explicit_0net.json').read_bytes())]
    hashes = {run['binary_sha256'] for record in records for run in record['runs'] if run['variant'] == variant}
    require(len(hashes) == 1, 'cache build changed across schedules')
    if current:
        measured = {role: {run['binary_sha256'] for record in records for run in record['runs']
                           if run['variant'] == role} for role in ('stock', 'observer')}
        require(all(len(values) == 1 for values in measured.values()), 'cache role changed across schedules')
        validate_default_build(json.loads((CURRENT / 'build.json').read_bytes()),
                               {role: values.pop() for role, values in measured.items()})
    return hashes.pop()


def verify_schedules(folder, current):
    if current:
        verify_group(ROOT, sorted(folder.glob('*.json*')), CURRENT_SHA, 'default cache and UDP reuse')
        records = json.loads(gzip.decompress((folder / 'schedules.json.gz').read_bytes()))
    else:
        records = [json.loads((folder / f'{suite}.json').read_bytes()) for suite in SUITES]
    require([record['suite'] for record in records] == list(SUITES), 'cache schedule missing or repeated')
    binaries, processes = {}, set()
    for record in records:
        suite = record['suite']
        validate_runtime_source(record['runtime_source'], ROOT, record['source_commit'], require_current=current)
        for run in record['runs']:
            if current:
                run['report'] = checker_report(suite, run['report'])
            report = run['report']
            validate_wire(suite, report, current=current)
            if not current and run['variant'] == 'observer':
                validate_suite(suite, run['snapshots'], report)
            ids = report.get('process_ids', [report.get('process_id')])
            require(processes.isdisjoint(ids), 'cache daemon reused across schedules')
            processes.update(ids)
            require(binaries.setdefault(run['variant'], run['binary_sha256']) == run['binary_sha256'],
                    'cache schedule binary differs')
        if current:
            validate_record(record)
    require(len(processes) == 72 and len(set(binaries.values())) == 2, 'cache process or role coverage differs')
    if current:
        validate_default_build(json.loads((folder / 'build.json').read_bytes()), binaries)
    return binaries, processes


def verify_signed(current):
    if current:
        # Keep the full integrated-forwarder qualification as its own gate,
        # then bind the combined cache gate to the separately refreshed pair.
        forwarder.verify()
        import verify_s05_integrated_authority_current as current_authority

        current_authority.verify()
        build = json.loads((current_authority.FOLDER / 'build.json').read_bytes())
        folder = current_authority.FOLDER
    else:
        build = None
        folder = FOLDER
    records = [json.loads((folder / f'integrated-{repeat}.json').read_bytes()) for repeat in 'ab']
    for record in records:
        if current:
            require(record['source_commit'] == build['source_commit'], 'signed replay producer differs')
            validate_integrated_build(record, build['daemon']['binary_sha256'],
                                      build['peer']['binary_sha256'])
        else:
            validate_integrated(record, require_current=False)
    first, second = records
    require(set(first['process_ids']).isdisjoint(second['process_ids']) and
            first['daemon_sha256'] == second['daemon_sha256'] and
            first['peer_sha256'] == second['peer_sha256'] and first['results'] == second['results'],
            'independent integrated replay outcomes or processes differ')


def verify_reuse(folder, binaries, processes, *, require_current):
    for variant in ('stock', 'observer'):
        for repeat in ('a', 'b'):
            record = json.loads((folder / ('udp-reuse-' + variant + '-' + repeat + '.json')).read_bytes())
            validate_udp_reuse(record)
            validate_runtime_source(record['runtime_source'], ROOT, record['source_commit'], require_current=require_current)
            source = subprocess.check_output(['git', 'show', record['source_commit'] +
                                               ':tools/reference/replay_udp_port_reuse.py'], cwd=ROOT)
            require(not require_current or source == (ROOT / 'tools/reference/replay_udp_port_reuse.py').read_bytes(),
                    'UDP reuse collector changed since capture')
            require(record['source_sha256'] == hashlib.sha256(source).hexdigest() and
                    record['ephemeral_port_range'] == [40000, 40001] and
                    record['binary_sha256'] == binaries[variant], 'UDP reuse source or binary differs')
            ids = {row['pid'] for row in record['trials']}
            require(processes.isdisjoint(ids), 'UDP reuse process repeated across captures')
            processes.update(ids)
            rows = record['snapshots']
            if variant == 'stock':
                require(rows == [], 'stock emitted UDP reuse snapshots')
                continue
            validate_snapshots(rows)
            require({row['pid'] for row in rows} == ids, 'UDP reuse observer process differs')
            for trial in record['trials']:
                observed = [row for row in rows if row['pid'] == trial['pid']]
                require(Counter(row['event'] for row in observed) ==
                        Counter(publish=trial['previous_transactions'] + 1, warm=1),
                        'UDP reuse publication or warm read missing')
                require(all(row['failure_count'] == 0 for row in observed),
                        'old UDP transaction introduced a failure cache entry')
                validate_warm_selection(trial, observed)


def validate_warm_selection(trial, rows):
    name = f"q{trial['previous_transactions']}.port-reuse.lab.example.com."
    require([row['event'] for row in rows] == ['publish'] * (len(rows) - 1) + ['warm'] and
            rows[-2]['name'] == rows[-1]['name'] == name, 'UDP reuse publication order differs')
    selected = [entry for entry in rows[-1]['entries'] if entry['selected']]
    require(len(selected) == 1 and selected[0]['name'] == name and selected[0]['positive'] is True
            and selected[0]['fresh'] is True, 'UDP reuse selected a different warm answer')


def verify(*, require_current=True):
    require(type(require_current) is bool, 'runtime qualification mode must be boolean')
    verify_group(ROOT, sorted(FOLDER.glob('*.json')), ARCHIVE_SHA, 'historical cache and UDP evidence')
    verify_group(ROOT, sorted(PRE_RESOURCE.glob('*.json*')), PRE_RESOURCE_SHA, 'archived default cache and UDP reuse')
    verify_group(ROOT, sorted(PRE_LIFETIME.glob('*.json*')), PRE_LIFETIME_SHA,
                 'default cache and UDP reuse before the DNSSEC lifetime correction')
    verify_group(ROOT, sorted(PRE_EXPIRY.glob('*.json*')), PRE_EXPIRY_SHA,
                 'default cache and UDP reuse before the signature-expiry correction')
    verify_group(ROOT, sorted(PRE_Q046.glob('*.json*')), PRE_Q046_SHA, 'default cache before Q046')
    verify_group(ROOT, sorted(PRE_RETRY.glob('*.json*')), PRE_RETRY_SHA, 'default cache before retry counters')
    verify_group(ROOT, sorted(PRE_REFRESH.glob('*.json*')), PRE_REFRESH_SHA, 'default cache at 68857437')
    verify_group(ROOT, sorted(PRE_RELOAD.glob('*.json*')), PRE_RELOAD_SHA, 'default cache at 0ffdc971')
    verify_group(ROOT, sorted(PRE_ACCOUNTING.glob('*.json*')), PRE_ACCOUNTING_SHA, 'default cache at c1ee97d7')
    verify_group(ROOT, sorted(PRE_DOH_BODY.glob('*.json*')), PRE_DOH_BODY_SHA, 'default cache at bc8be5d9')
    verify_group(ROOT, sorted(PRE_DNSCRYPT_OWNERSHIP.glob('*.json*')), PRE_DNSCRYPT_OWNERSHIP_SHA, 'default cache at 6e772bdb')
    verify_group(ROOT, sorted(PRE_PERSISTENCE.glob('*.json*')), PRE_PERSISTENCE_SHA, 'default cache at 97b09ef5')
    verify_group(ROOT, sorted(PRE_NATIVE_QUIC.glob('*.json*')), PRE_NATIVE_QUIC_SHA, 'default cache at 83de0832')
    verify_group(ROOT, sorted(PRE_INDEXED_CACHE.glob('*.json*')), PRE_INDEXED_CACHE_SHA, 'default cache at b142287c')
    verify_group(ROOT, sorted(PRE_C76_CACHE.glob('*.json*')), PRE_C76_CACHE_SHA, 'default cache at c76eb208')
    validate_tc_regression(json.loads((FOLDER / 'incomplete-tc-regression.json').read_bytes()))
    validate_regression(json.loads((FOLDER / 'malformed-regression.json').read_bytes()))
    folder = CURRENT if require_current else FOLDER
    binaries, processes = verify_schedules(folder, require_current)
    verify_reuse(folder, binaries, processes, require_current=require_current)
    verify_signed(require_current)
    return len(SUITES)


if __name__ == '__main__':
    print(verify(), 'paired cache schedules and both signed integrated runs verified.')
