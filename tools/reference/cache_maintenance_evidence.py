"""Source-bound cache-pressure packets beside local authority and separate library assertions."""

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import select
import sys
import subprocess
import time

import evidence_parent as parent

from capture_process import run_trial
from compare_authority import response, verify as verify_authority
from compare_policy_lists import require
from compare_resolver_pressure_reuse import verify_record
from replay_authority import query
from replay_native_stale_referral import require_isolated_namespace
from replay_resolver_service import channel, daemon, receive
from runtime_source import capture_runtime_source, validate_runtime_source

ROOT = Path(__file__).resolve().parents[2]
ARCHIVE_FOLDER = ROOT / 'evidence/s05/cache-maintenance-lifecycle'
ARCHIVE_SHA = 'd855d26f9902c6eb1ec990c7a47e831f984b2a36bac1db21a3d456860bc69234'
PREVIOUS = ROOT / 'evidence/s05/cache-maintenance-admission-refresh'
ACCOUNTING = ROOT / 'evidence/s05/cache-maintenance-accounting-refresh'
MATERIAL = ROOT / 'evidence/s05/cache-maintenance-material-refresh'
REFRESHED = ROOT / 'evidence/s05/cache-maintenance-f698fba4'
REFRESHED_SHA = '71b29248885fb11bf4c2317af3fbc7d7a34ee466137be80ceca9a40684815922'
PRIOR_RUNTIME = ROOT / 'evidence/s05/cache-maintenance-4fc0c7d8'
PRIOR_RUNTIME_SHA = '4fb224daa00276b3eede0cefcffee9691f05ddd2527584d53f69bec6007cb8e4'
PRE_RESOURCE = ROOT / 'evidence/s05/cache-maintenance-74d2b654'
PRE_RESOURCE_SHA = '0f3a884f837f0f5eeb811a11c4a1a2625d853ae751daa3e6be961559766572da'
PRE_TTL = ROOT / 'evidence/s05/cache-maintenance-57dc821a'
PRE_TTL_SHA = '7fc3ba093e855f9961cb78efcaa3db387c3694cc46b32fe0f231b1f5979b2080'
PRE_EXPIRY = ROOT / 'evidence/s05/cache-maintenance-a0e0db54'
PRE_EXPIRY_SHA = '209b72410426ab1bd53bb7f8deff81448092dd9fbeecd3340e1184748655922e'
PRE_Q046 = ROOT / 'evidence/s05/cache-maintenance-1024c3eb'
PRE_Q046_SHA = 'c1e2efe3f64f7c26f4d5258e74198199730a60539da1a60193d73d568a49231d'
PRE_SHUTDOWN = ROOT / 'evidence/s05/cache-maintenance-68dc24e0'
PRE_SHUTDOWN_SHA = '4ae9d5f95e54406af082321300bd2f504d180568f7a9871c0ff8a7749a18083b'
PRE_RELOAD = ROOT / 'evidence/s05/cache-maintenance-1ae0e49c'
PRE_RELOAD_SHA = '262d52a5a05bbc8f4b6835b19492c26976f9ea869508983eeec28f65e08d5ac5'
PRE_ADMISSION = ROOT / 'evidence/s05/cache-maintenance-1029825c'
PRE_ADMISSION_SHA = '320cabd428ad5c6d7eb33df81d4ddbabd3e27735db0d441990b14c907fedbd5a'
PRE_DESCRIPTORS = ROOT / 'evidence/s05/cache-maintenance-6952ac57'
PRE_DESCRIPTORS_SHA = '4e2e1038d5318a98ba8cc51cbdaf777d707f7b666f613e7e032517f87ab24412'
PRE_DOH_SESSIONS = ROOT / 'evidence/s05/cache-maintenance-636825e2'
PRE_DOH_SESSIONS_SHA = '2842d0f477320f3b91c0b51d4860c201593cdc5166a97479bb70501e42827d8b'
PRE_SCHEMA_SIX = ROOT / 'evidence/s05/cache-maintenance-d6f56980'
PRE_SCHEMA_SIX_SHA = 'e31b192cff888a520174de2e8ea771795d18ec243f2d63274885b6f7c81d27af'
PRE_SCHEMA_SEVEN = ROOT / 'evidence/s05/cache-maintenance-732b59a2'
PRE_SCHEMA_SEVEN_SHA = 'c042e654f320259e4dc0083c2e65476a025e95e1f067a2b5f771e9a7d543e455'
PRE_ACCOUNTING = ROOT / 'evidence/s05/cache-maintenance-eae66e9d'
PRE_ACCOUNTING_SHA = '8e1a29036295b63871748410591e96b52f9f719a9d4e5c4a74cf8601b276e2de'
PRE_HTTPS_ORIGIN = ROOT / 'evidence/s05/cache-maintenance-f0e77236'
PRE_HTTPS_ORIGIN_SHA = '56b6968d8d067151b28fc013f01f291e12290ab8547e9f908a396a500c606ed8'
PRE_DOH_BODY = ROOT / 'evidence/s05/cache-maintenance-0f904f94'
PRE_DOH_BODY_SHA = 'd79ef9c84898841e30e7a2a04bc8f9b05672451adfcd79ddb0a78f1757b440b5'
PRE_DNSCRYPT_OWNERSHIP = ROOT / 'evidence/s05/cache-maintenance-1c08325c'
PRE_DNSCRYPT_OWNERSHIP_SHA = '01a3a840baf83f62e2dbcd0765629075a20795ea37a085e34d4dc2d3ea0c36d4'
PRE_PERSISTENCE = ROOT / 'evidence/s05/cache-maintenance-873b419e'
PRE_PERSISTENCE_SHA = '3a8807da68d6505623d14cd8a51ca48bbccd765f5a454a37bea7a100d9fc74b0'
PRE_MULTI_PEER = ROOT / 'evidence/s05/cache-maintenance-22cc80b7'
PRE_MULTI_PEER_SHA = 'a21b51c71b148880b11d77562ffa70cc82df025358f97e7c850236d684ddc4d0'
PRE_NATIVE_QUIC = ROOT / 'evidence/s05/cache-maintenance-dbf58b30'
PRE_NATIVE_QUIC_SHA = '4371329e2f6a9fc929113303065d1afe40495ba0249c556c1660113422451fdc'
PRE_AAAA = ROOT / 'evidence/s05/cache-maintenance-bc33404c'
PRE_AAAA_SHA = '4c484f8b7253907b65b5c3a2177ea823a5d342d2768390b06eca60d4068eaa21'
PRE_REPORT_TEST = ROOT / 'evidence/s05/cache-maintenance-222b621d'
PRE_REPORT_TEST_SHA = 'ceb11ebc3d60c2081a682fd256410f3050ccee4bc4c20ee312381d87bd3cc216'
PRE_INDEXED_CACHE = ROOT / 'evidence/s05/cache-maintenance-266af6cb'
PRE_INDEXED_CACHE_SHA = '9adda799e772db8fa331f6c48943e0de9a462666d8b935ac1a1bc8f6494d4fc6'
PREVIOUS_SOURCE = ROOT / 'evidence/s05/cache-maintenance-eca66a1b'
PREVIOUS_SOURCE_SHA = 'fd3dd44901761f4b5e82b834456e85a3a6a148a4cf022feb4a3e132e55bb5a21'
FOLDER = ROOT / 'evidence/s05/cache-maintenance-4cf49abc'
INPUT = 'evidence/s05/resolver-cache-pressure-inputs.json'
REFERENCE = 'evidence/s05/resolver-cache-pressure-reference.json'
DAEMON_PARENT = 'evidence/s05/waiter-deadlines-encrypted-refresh/report.json'
LIBRARY_PARENT = 'evidence/s05/native-waiter-lifecycle-encrypted-refresh/report.json'
SELF = 'tools/reference/cache_maintenance_evidence.py'
PREVIOUS_SHA = '512eb6cce3fa7c166bd53505556a85bb78cd0aeb7c63604d00f6165a650dec21'
ACCOUNTING_SHA = 'e2142ad6f54373195f3b110edc210e875e9b79fa3d44d618c4612cbd02ffba91'
MATERIAL_SHA = 'e6669e16a69859609c9e459fd0f0da1669691a88b7745bcbb05d398e40df358a'
GROUP_SHA = '4ed73106df2a8736f8fe4ac923baaf37b965e883e50605942a87207af93a2ae5'
LEGACY_TESTS = tuple('native::pool::tests::' + name for name in (
    'pressure_rechecks_refreshed_expiry_and_keeps_stale_eligible_entries_in_fifo_order',
    'byte_pressure_reclaims_two_expired_victims_within_one_bounded_search',
    'pressure_falls_back_to_fifo_when_the_only_aged_entry_is_outside_the_window'))
TESTS = (*LEGACY_TESTS[:2],
         'native::pool::tests::s05_cache_maintenance_byte_pressure_scans_expired_entries_across_the_sixteen_entry_boundary')
SOURCES = (INPUT, REFERENCE, DAEMON_PARENT, LIBRARY_PARENT, SELF,
           'evidence/s05/cache-maintenance-lifecycle/inputs.json', 'evidence/s06/authority-reference.json',
           'tools/reference/runtime_source.py', 'tools/reference/capture_process.py',
           'tools/reference/compare_authority.py', 'tools/reference/compare_policy_lists.py',
           'tools/reference/compare_resolver_pressure_reuse.py', 'tools/reference/compare_resolver_cache_admission.py',
           'tools/reference/replay_authority.py', 'tools/reference/replay_resolver_service.py',
           'tools/reference/replay_native_stale_referral.py', 'tools/reference/policy_report_wire.py',
           'tools/reference/compare_resolver_sharing.py', 'tools/reference/compare_resolver_stale.py')


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def same(first, second):
    return json.dumps(first, sort_keys=True, allow_nan=False) == json.dumps(second, sort_keys=True, allow_nan=False)


def source(commit, current=False, parents=None):
    paths = SOURCES
    if parents is not None:
        refs = parent.references(ROOT, parents, dict(daemon=DAEMON_PARENT, library=LIBRARY_PARENT))
        paths = parent.source_paths((*SOURCES, (PREVIOUS / "inputs.json").relative_to(ROOT).as_posix()), refs)
    # Keep the capture recipe independent of the archive reader.
    if not current:
        from committed_sources import source_digests
        return source_digests(ROOT, commit, paths)

    values = {p: hashlib.sha256(subprocess.check_output(['git', 'show', f'{commit}:{p}'], cwd=ROOT)).hexdigest()
              for p in paths}
    require(all(sha(ROOT / p) == value for p, value in values.items()), 'cache-pressure producer is dirty')
    return values


def fixtures():
    from reviewed_evidence import verify_group
    paths = [ROOT / f'evidence/s05/{stem}-{kind}.json'
             for stem in ('resolver-doq-reuse', 'resolver-cache-pressure', 'resolver-doq-views')
             for kind in ('inputs', 'reference')]
    verify_group(ROOT, paths, '17c7a0899e9d9d03671b635c58e7b785a53dcbd91cf15754eab9469330d103d5',
                 'original DoQ and pressure observations')
    inputs = (ROOT / INPUT).read_bytes(); reference = json.loads((ROOT / REFERENCE).read_bytes())
    require(inputs == (PREVIOUS / 'inputs.json').read_bytes() == (FOLDER / 'inputs.json').read_bytes(), 'cache-pressure frozen inputs differ')
    verify_record(reference, inputs)
    local, = [r for r in verify_authority() if r['id'] == 41003]
    return json.loads(inputs), reference['trial']['rows'], local


def zone():
    return dict(origin='lab.example.com.', serial=1, primary='ns.lab.example.com.', records=[
        dict(name='host.lab.example.com.', type='A', value='192.0.2.2', ttl=60)])


def worker(binary):
    require_isolated_namespace()
    spec, frozen, local = fixtures(); processes = []; rows = []
    with channel() as peer, daemon(peer, processes=processes, zone=zone(), binary=binary, entries=2) as (client, addr):
        child = processes[0]; child_ns = os.readlink(f'/proc/{child.pid}/ns/net')
        for index, expected in enumerate(frozen):
            if index == 2:
                started = time.monotonic(); time.sleep(spec['age_gap_ms'] / 1000)
                gap_ms = (time.monotonic() - started) * 1000
            wire = bytes.fromhex(expected['query_hex']); client.send(wire); event = None
            if index < 3:
                data, origin = peer.recvfrom(4096)
                reply = data[:2] + bytes.fromhex(expected['peer']['response_hex'])[2:]
                peer.sendto(reply, origin)
                event = dict(source=origin, destination=peer.getsockname(), query_hex=data.hex(), response_hex=reply.hex())
            exchange = receive(client, wire)
            started = time.monotonic()
            require(not select.select([client, peer], [], [], spec['observation_ms'] / 1000)[0],
                    'cache-pressure unexpected peer work or extra reply')
            rows.append(dict(**exchange, peer=event, quiet_ms=(time.monotonic() - started) * 1000))
            if index == 2:
                local_query = query(local['id'], 'host.lab.example.com', 1, 0x100)
                client.send(local_query); authority = receive(client, local_query)
                started = time.monotonic()
                require(not select.select([client, peer], [], [], spec['observation_ms'] / 1000)[0],
                        'local authority contacted peer')
                authority['quiet_ms'] = (time.monotonic() - started) * 1000
        record = dict(schema=1, worker_pid=os.getpid(), daemon_pid=child.pid,
                      parent_netns=os.environ['TDNS_STALE_PARENT_NETNS'], worker_netns=os.readlink('/proc/self/ns/net'),
                      daemon_netns=child_ns, peer=peer.getsockname(), client=client.getsockname(), listener=addr,
                      limits=dict(entries=2), authority=zone(), gap_ms=gap_ms, rows=rows, local=authority)
    record['exit_code'] = child.returncode
    print('cache-maintenance-observation ' + json.dumps(record))


def duration(value, minimum):
    return type(value) in (int, float) and math.isfinite(value) and value >= minimum


def endpoint(value):
    require(type(value) is list and len(value) == 2 and value[0] == '127.0.0.1' and
            type(value[1]) is int and 0 < value[1] < 65536, 'cache-pressure physical endpoint differs')
    return value


def normalize(raw):
    spec, frozen, local = fixtures()
    require(type(raw['schema']) is int and raw['schema'] == 1, 'cache-pressure schema differs')
    for key in ('worker_pid', 'daemon_pid'):
        require(type(raw[key]) is int and raw[key] > 0, 'cache-pressure process identity missing')
    for key in ('parent_netns', 'worker_netns', 'daemon_netns'):
        require(type(raw[key]) is str and re.fullmatch(r'net:\[\d+\]', raw[key]) is not None, 'cache-pressure namespace missing')
    require(raw['parent_netns'] != raw['worker_netns'] == raw['daemon_netns'], 'cache-pressure namespace is not isolated')
    require(type(raw['exit_code']) is int and raw['exit_code'] == 0 and same(raw['limits'], dict(entries=2)) and
            same(raw['authority'], zone()), 'cache-pressure configuration or shutdown differs')
    for key in ('peer', 'client', 'listener'):
        endpoint(raw[key])
    require(duration(raw['gap_ms'], spec['age_gap_ms']) and len(raw['rows']) == 4, 'cache-pressure age gap or steps missing')
    rows = []
    for index, (seen, expected) in enumerate(zip(raw['rows'], frozen, strict=True)):
        require(seen['query_hex'] == expected['query_hex'] and seen['response_hex'] == expected['response_hex'] and
                duration(seen['quiet_ms'], spec['observation_ms']), 'cache-pressure original reply or quiet window differs')
        event = seen['peer']; native_do = None
        if index < 3:
            require(type(event) is dict and endpoint(event['source']) and event['destination'] == raw['peer'],
                    'cache-pressure peer source or destination differs')
            wire = bytes.fromhex(event['query_hex']); ident = int.from_bytes(wire[:2], 'big')
            require(wire == query(ident, spec['names'][index], 1, 0x100, dnssec_ok=True) and
                    event['response_hex'] == (wire[:2] + bytes.fromhex(expected['peer']['response_hex'])[2:]).hex(),
                    'cache-pressure peer wire correlation differs')
            native_do = True
        else:
            require(event is None, 'cache-pressure warm read contacted peer')
        rows.append(dict(query_sha256=hashlib.sha256(bytes.fromhex(seen['query_hex'])).hexdigest(),
                         response_sha256=hashlib.sha256(bytes.fromhex(seen['response_hex'])).hexdigest(),
                         peer_requests=int(event is not None), upstream_do=native_do, quiet_ms=seen['quiet_ms']))
    local_fields = response(raw['local'], 'host.lab.example.com', 1, 0x100)
    require(duration(raw['local']['quiet_ms'], spec['observation_ms']) and
            raw['local']['query_hex'] == query(local['id'], 'host.lab.example.com', 1, 0x100).hex() and
            same(local_fields, [local[k] for k in ('flags', 'answer', 'authority', 'additional')]),
            'cache-pressure local authority reply differs')
    return dict(worker_pid=raw['worker_pid'], daemon_pid=raw['daemon_pid'], isolated_loopback=True,
                original_reply_matches=4, local_reply_match=True, peer_requests=[1, 1, 1, 0],
                gap_ms=raw['gap_ms'], rows=rows, local_quiet_ms=raw['local']['quiet_ms'],
                local_query_sha256=hashlib.sha256(bytes.fromhex(raw['local']['query_hex'])).hexdigest(),
                local_response_fields=local_fields)


def library_result(log, name):
    text = log.read_text()
    require(f'test {name} ... ok' in text and 'running 1 test' in text and
            'test result: ok. 1 passed; 0 failed; 0 ignored;' in text, 'cache-pressure library case did not pass exactly once')
    return dict(case=name, tests_passed=1, log_sha256=sha(log))


def validate(report, *, require_current=True):
    spec, frozen, local = fixtures(); build = report['build']; commit = build['source_commit']
    require(set(report) == {'schema', 'case', 'build', 'daemons', 'library', 'raw_sha256', 'approval'} and
            type(report['schema']) is int and report['schema'] in (1, 2) and report['case'] == spec['case'] and
            build['source_sha256'] == source(commit, parents=build.get('parents')), 'cache-pressure report or source schema differs')
    require(type(build['runtime_source'].get('schema')) is int, 'cache-pressure runtime schema requires integer')
    validate_runtime_source(build['runtime_source'], ROOT, commit, require_current=require_current)
    refs = parent.references(ROOT, build.get('parents'), dict(daemon=DAEMON_PARENT, library=LIBRARY_PARENT))
    for key, ref in refs.items():
        recorded = parent.load_build(ROOT, ref, build['source_sha256'])
        require(same(build[key], recorded), 'cache-pressure build parent differs')
        validate_runtime_source(recorded['runtime_source'], ROOT, recorded['source_commit'], require_current=require_current)
    require(len(report['daemons']) == 2 and len(report['library']) == 6, 'cache-pressure repeated profiles missing')
    expected_names = {f'daemon-{i}.log' for i in range(2)} | {f'library-{i}.log' for i in range(6)}
    require(set(report['raw_sha256']) == expected_names and all(type(v) is str and re.fullmatch('[a-f0-9]{64}', v)
            for v in report['raw_sha256'].values()), 'cache-pressure raw inventory differs')
    identities = set()
    for index, seen in enumerate(report['daemons']):
        for key in ('worker_pid', 'daemon_pid'):
            value = seen[key]; require(type(value) is int and value > 0 and value not in identities, 'cache-pressure process reused')
            identities.add(value)
        require(seen['isolated_loopback'] is True and type(seen['original_reply_matches']) is int and
                seen['original_reply_matches'] == 4 and seen['local_reply_match'] is True and
                same(seen['peer_requests'], [1, 1, 1, 0]) and duration(seen['gap_ms'], spec['age_gap_ms']) and
                duration(seen['local_quiet_ms'], spec['observation_ms']) and len(seen['rows']) == 4 and
                seen['local_query_sha256'] == hashlib.sha256(query(local['id'], 'host.lab.example.com', 1, 0x100)).hexdigest() and
                same(seen['local_response_fields'], [local[k] for k in ('flags', 'answer', 'authority', 'additional')]),
                'cache-pressure measured outcomes differ')
        for step, (row, expected) in enumerate(zip(seen['rows'], frozen, strict=True)):
            require(all(row[k + '_sha256'] == hashlib.sha256(bytes.fromhex(expected[k + '_hex'])).hexdigest()
                        for k in ('query', 'response')) and type(row['peer_requests']) is int and
                    row['peer_requests'] == int(step < 3) and row['upstream_do'] is (True if step < 3 else None) and
                    duration(row['quiet_ms'], spec['observation_ms']), 'cache-pressure normalized wire or work differs')
    tests = TESTS if report['schema'] == 2 else LEGACY_TESTS
    require(not require_current or report['schema'] == 2, 'cache-pressure boundary sweep required')
    for index, row in enumerate(report['library']):
        require(row['case'] == tests[index % len(tests)] and type(row['tests_passed']) is int and row['tests_passed'] == 1 and
                type(row['pid']) is int and row['pid'] > 0 and row['pid'] not in identities and
                row['log_sha256'] == report['raw_sha256'][f'library-{index}.log'], 'cache-pressure library result differs')
        identities.add(row['pid'])
    require(report['approval'] == 'pending independent review', 'cache-pressure approval fabricated')
    return 8


def read_daemon(log):
    raw, = [json.loads(line.removeprefix('cache-maintenance-observation ')) for line in log.read_text().splitlines()
            if line.startswith('cache-maintenance-observation ')]
    return normalize(raw)


def audit(work):
    report = json.loads((work / 'report.json').read_bytes()); validate(report)
    for name, checksum in report['raw_sha256'].items():
        require(sha(work / name) == checksum, 'cache-pressure raw record differs')
    require(same(report['daemons'], [read_daemon(work / f'daemon-{i}.log') for i in range(2)]),
            'cache-pressure normalized observations differ from raw')
    for index, row in enumerate(report['library']):
        require(same({k: v for k, v in row.items() if k != 'pid'}, library_result(work / f'library-{index}.log', row['case'])),
                'cache-pressure library raw result differs')
    paths = json.loads((work / 'binaries.json').read_bytes())
    require(sha(Path(paths['daemon'])) == report['build']['daemon']['stock']['binary_sha256'] and
            sha(Path(paths['library'])) == report['build']['library']['variants']['stock']['binary_sha256'],
            'cache-pressure executable changed')
    return 8


def collect(work, binary, library):
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    import verify_waiter_deadlines as paired
    import verify_native_waiter_lifecycle as library_case
    require(paired.verify() == 32 and library_case.verify() == 26, 'cache-pressure current build parents are not qualified')
    refs = dict(daemon=parent.reference(ROOT, paired.FOLDER / 'report.json'),
                library=parent.reference(ROOT, library_case.FOLDER / 'report.json'))
    sources = source(commit, current=True, parents=refs); runtime = capture_runtime_source(ROOT, commit)
    work.mkdir(); binaries = dict(daemon=str(binary), library=str(library))
    (work / 'binaries.json').write_text(json.dumps(binaries) + '\n')
    builds = {key: parent.load_build(ROOT, ref, sources) for key, ref in refs.items()}
    require(sha(binary) == builds['daemon']['stock']['binary_sha256'] and
            sha(library) == builds['library']['variants']['stock']['binary_sha256'], 'cache-pressure supplied binary differs')
    report = dict(schema=2, case=fixtures()[0]['case'], build=dict(source_commit=commit, source_sha256=sources,
                  runtime_source=runtime, parents=refs, **builds), daemons=[], library=[], raw_sha256={}, approval='pending independent review')
    for index in range(2):
        name = f'daemon-{index}.log'; log = work / name
        run_trial(['env', 'TDNS_STALE_PARENT_NETNS=' + os.readlink('/proc/self/ns/net'), 'unshare', '-Urn',
                   sys.executable, '-B', str(ROOT / SELF), '--worker', str(binary)], cwd=ROOT, log=log)
        report['daemons'].append(read_daemon(log)); report['raw_sha256'][name] = sha(log)
    for index, name in enumerate(TESTS * 2):
        path = work / f'library-{index}.log'
        pid = run_trial(['unshare', '-Urn', str(library), name, '--exact', '--nocapture', '--test-threads=1'], cwd=ROOT, log=path)
        report['library'].append(library_result(path, name) | dict(pid=pid))
        report['raw_sha256'][path.name] = sha(path)
    validate(report); (work / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    return audit(work)


def verify_archive():
    from reviewed_evidence import verify_group
    verify_group(ROOT, [ARCHIVE_FOLDER / 'inputs.json', ARCHIVE_FOLDER / 'report.json'], ARCHIVE_SHA, 'recorded cache maintenance replay')
    return validate(json.loads((ARCHIVE_FOLDER / 'report.json').read_bytes()), require_current=False)


def verify(*, require_current=True):
    require(type(require_current) is bool, 'cache maintenance qualification mode must be boolean')
    from reviewed_evidence import verify_group
    require(verify_archive() == 8, 'cache-pressure archived matrix incomplete')
    for folder, digest in (
            (PREVIOUS, PREVIOUS_SHA), (ACCOUNTING, ACCOUNTING_SHA), (MATERIAL, MATERIAL_SHA),
            (REFRESHED, REFRESHED_SHA), (PRIOR_RUNTIME, PRIOR_RUNTIME_SHA),
            (PRE_RESOURCE, PRE_RESOURCE_SHA),
            (PRE_TTL, PRE_TTL_SHA),
            (PRE_EXPIRY, PRE_EXPIRY_SHA), (PRE_Q046, PRE_Q046_SHA),
            (PRE_SHUTDOWN, PRE_SHUTDOWN_SHA), (PRE_RELOAD, PRE_RELOAD_SHA), (PRE_ADMISSION, PRE_ADMISSION_SHA),
            (PRE_DESCRIPTORS, PRE_DESCRIPTORS_SHA),
            (PRE_DOH_SESSIONS, PRE_DOH_SESSIONS_SHA),
            (PRE_SCHEMA_SIX, PRE_SCHEMA_SIX_SHA),
            (PRE_SCHEMA_SEVEN, PRE_SCHEMA_SEVEN_SHA),
            (PRE_ACCOUNTING, PRE_ACCOUNTING_SHA),
            (PRE_HTTPS_ORIGIN, PRE_HTTPS_ORIGIN_SHA),
            (PRE_DOH_BODY, PRE_DOH_BODY_SHA),
            (PRE_DNSCRYPT_OWNERSHIP, PRE_DNSCRYPT_OWNERSHIP_SHA),
            (PRE_PERSISTENCE, PRE_PERSISTENCE_SHA),
            (PRE_MULTI_PEER, PRE_MULTI_PEER_SHA),
            (PRE_NATIVE_QUIC, PRE_NATIVE_QUIC_SHA),
            (PRE_AAAA, PRE_AAAA_SHA),
            (PRE_REPORT_TEST, PRE_REPORT_TEST_SHA),
            (PRE_INDEXED_CACHE, PRE_INDEXED_CACHE_SHA),
            (PREVIOUS_SOURCE, PREVIOUS_SOURCE_SHA)):
        report = folder / 'report.json'
        verify_group(ROOT, [folder / 'inputs.json', report], digest, folder.name)
        require(validate(json.loads(report.read_bytes()), require_current=False) == 8,
                f'archived {folder.name} matrix incomplete')
    require(GROUP_SHA is not None, 'cache-pressure lifecycle replay not qualified')
    verify_group(ROOT, [FOLDER / 'inputs.json', FOLDER / 'report.json'], GROUP_SHA, 'cache maintenance lifecycle replay')
    return validate(json.loads((FOLDER / 'report.json').read_bytes()), require_current=require_current)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--worker', type=Path); parser.add_argument('--collect', type=Path)
    parser.add_argument('--binary', type=Path); parser.add_argument('--library', type=Path); parser.add_argument('--audit', type=Path)
    args = parser.parse_args()
    if args.worker:
        worker(args.worker.resolve())
    elif args.collect:
        require(args.binary is not None and args.library is not None, 'supply frozen daemon and library binaries')
        print(collect(args.collect.resolve(), args.binary.resolve(), args.library.resolve()), 'cache maintenance processes captured and audited')
    elif args.audit:
        print(audit(args.audit.resolve()), 'cache maintenance raw processes audited')
    else:
        print(verify(), 'current-source cache maintenance processes verified; independent review remains open')
