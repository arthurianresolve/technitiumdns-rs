"""Capture and verify the source-bound seven-step DoQ view replay."""

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys

import evidence_parent as parent

from compare_policy_lists import require
from compare_resolver_pressure_reuse import verify_record
from runtime_source import capture_runtime_source, validate_runtime_source

ROOT = Path(__file__).resolve().parents[2]
ARCHIVE_FOLDER = ROOT / 'evidence/s05/doq-views-lifecycle'
ARCHIVE_SHA = '92a2185604489a91f8208e282f47d262816a930fbce4a931d0420bca680cad05'
PREVIOUS = ROOT / 'evidence/s05/doq-views-admission-refresh'
ACCOUNTING = ROOT / 'evidence/s05/doq-views-accounting-refresh'
MATERIAL = ROOT / 'evidence/s05/doq-views-material-refresh'
REFRESHED = ROOT / 'evidence/s05/doq-views-f698fba4'
REFRESHED_SHA = '09774e47590479ae8239a10771c6eeb942df8cccb86fa87205a9e9b801cf84a2'
PRIOR_RUNTIME = ROOT / 'evidence/s05/doq-views-4fc0c7d8'
PRIOR_RUNTIME_SHA = 'e6d8a680e5b2b0cc73f26aebc629d730e7114cffb4a6c70cb7a81810cec857a4'
PRE_RESOURCE = ROOT / 'evidence/s05/doq-views-74d2b654'
PRE_RESOURCE_SHA = 'd47072e94c85956bebdfbdd69e7e5c3ca3430816c238219720600f6b383b2c71'
PRE_TTL = ROOT / 'evidence/s05/doq-views-57dc821a'
PRE_TTL_SHA = '1fe1be206c35f26accd94bb453ae8bd9d51001b42d355f074321789ae576c538'
PRE_EXPIRY = ROOT / 'evidence/s05/doq-views-a0e0db54'
PRE_EXPIRY_SHA = '1b40884f1a5aef857457b7e9c19469c8eaaf4c71305983d73ba255c1adb0c5e5'
PRE_Q046 = ROOT / 'evidence/s05/doq-views-1024c3eb'
PRE_Q046_SHA = 'a0c74c1b8533a234dac5fdeabdd995825836467eea3dabbac42da9785c15238f'
PRE_SHUTDOWN = ROOT / 'evidence/s05/doq-views-68dc24e0'
PRE_SHUTDOWN_SHA = 'f048f64b861bd303581b6b894eb016092fb2fb14f587f4fb79d7986b16b70f3c'
PRE_RELOAD = ROOT / 'evidence/s05/doq-views-1ae0e49c'
PRE_RELOAD_SHA = '063a1cd1d15a7367ac4862904b385ae4552965b1f868a153c74f66b762ee8ce0'
PRE_ADMISSION = ROOT / 'evidence/s05/doq-views-1029825c'
PRE_ADMISSION_SHA = 'ba464b729adb253e6a63f2db8467b57d54d5e1d5efbd905e274aa31265d291e5'
PRE_DESCRIPTORS = ROOT / 'evidence/s05/doq-views-6952ac57'
PRE_DESCRIPTORS_SHA = '9bd4b7adb16cafe666c07be4b1103105dfa7f4297a1d2a6852d56d70e4708e07'
PRE_TARGET_MASK = ROOT / 'evidence/s05/doq-views-636825e2'
PRE_TARGET_MASK_SHA = '8a95112a7a8cc884a3b9572473e888ddfdf9cb28f9e4c29d18fdbfec01b44e7f'
PRE_DOH_SESSIONS = ROOT / 'evidence/s05/doq-views-1f1f9700'
PRE_DOH_SESSIONS_SHA = '6a04f394a2245daec9a82e26a1fe994ce8e710f11d379965a32e708476a14b38'
PRE_DOH_WRITE = ROOT / 'evidence/s05/doq-views-d6f56980'
PRE_DOH_WRITE_SHA = 'd276abaf075e08cf5d54cf7f63ca65ffdfdef8463ee5abe9dc66a6afbaa62d19'
PRE_API_DOCS = ROOT / 'evidence/s05/doq-views-4a8358b3'
PRE_API_DOCS_SHA = 'bb2083261d5dacb95a0af5e6604dbebafa1bd47d71f65a09e952a8f10385f554'
PRE_SCHEMA_SIX = ROOT / 'evidence/s05/doq-views-228c44ed'
PRE_SCHEMA_SIX_SHA = '2459b2ac779a12611df3a666ee433cc19bc982f68487e34057acae0ae4f2b083'
PRE_SCHEMA_SEVEN = ROOT / 'evidence/s05/doq-views-732b59a2'
PRE_SCHEMA_SEVEN_SHA = '2779d7f09c0a53df6f3689c10792e89b478224c6e0edf226d8ebda37d3c9e908'
PRE_ACCOUNTING = ROOT / 'evidence/s05/doq-views-eae66e9d'
PRE_ACCOUNTING_SHA = '2757913767b0957e6fd60046b72e34cfd03a113403bcdd2a5a3848e2e03cdaf8'
PRE_HTTPS_ORIGIN = ROOT / 'evidence/s05/doq-views-f0e77236'
PRE_HTTPS_ORIGIN_SHA = '050c070f4a0b4dab9af1f396b9ad2f87b491708e74c0a038e5d133285d9277fd'
PRE_DOH_BODY = ROOT / 'evidence/s05/doq-views-0f904f94'
PRE_DOH_BODY_SHA = '1ed0948b5acfc042280a1c4fae5d7052f337097394bf53e3edd73d351a3e2f79'
PRE_DNSCRYPT_OWNERSHIP = ROOT / 'evidence/s05/doq-views-1c08325c'
PRE_DNSCRYPT_OWNERSHIP_SHA = 'f09d2fee82d4cfa9b964a5f48379aad91ec1d0dc191bc50731c4f01712949e32'
PRE_PERSISTENCE = ROOT / 'evidence/s05/doq-views-873b419e'
PRE_PERSISTENCE_SHA = '93b7b40513eae57dafa218b9b3437e78a6977f805867172481528de0340deb2d'
PRE_MULTI_PEER = ROOT / 'evidence/s05/doq-views-22cc80b7'
PRE_MULTI_PEER_SHA = '6e78800cf2726003199ee8556af635031cb944fcde43f1228225a7f26be6ac1e'
PRE_NATIVE_QUIC = ROOT / 'evidence/s05/doq-views-dbf58b30'
PRE_NATIVE_QUIC_SHA = 'b1399daca6a6acedc3567b531c0c27ecd0c9953f7eea236602f00b3dbba30178'
PRE_AAAA = ROOT / 'evidence/s05/doq-views-bc33404c'
PRE_AAAA_SHA = '6bca064675deb7b78a3dc20043598808520d132ecc6f8b8dfcd76ddb8baa4249'
PRE_REPORT_TEST = ROOT / 'evidence/s05/doq-views-222b621d'
PRE_REPORT_TEST_SHA = '7928257bb13b94b2eea3183cfb966d3d348d98eafc49b274702934fa52ad107b'
PRE_INDEXED_CACHE = ROOT / 'evidence/s05/doq-views-266af6cb'
PRE_INDEXED_CACHE_SHA = 'fe37f0cecd13d5ba72dade2710edace9e6fbf4b8aaa9f29b4b5c1bd7c3493ae4'
PREVIOUS_SOURCE = ROOT / 'evidence/s05/doq-views-eca66a1b'
PREVIOUS_SOURCE_SHA = '4a3d551c5ca25a6d0fbcb774fd87b7678fc33be77d870756d41b232b9008bcf8'
FOLDER = ROOT / 'evidence/s05/doq-views-94451ca0'
INPUT = 'evidence/s05/resolver-doq-views-inputs.json'
REFERENCE = 'evidence/s05/resolver-doq-views-reference.json'
PARENT = 'evidence/s05/waiter-deadlines-encrypted-refresh/report.json'
DRIVER = 'tools/reference/replay_doq_views.py'
CONTROL_COMMIT = '791420d2f055d803d8c62b51fcb0790678a83472'
PREVIOUS_SHA = 'b86a58686e5bc9d4e7abcc8a2319a02ca2cf425faca2a62480e59c72723742c1'
ACCOUNTING_SHA = '16a3e6247e47c4b214a7cfd371a318976ebb0d29b12fb753d49d2954b508e97c'
MATERIAL_SHA = 'a45beaff36b048278d57ddbcce777e0dd3f2fee7e071967f54031eae7090e302'
GROUP_SHA = '04dff60ed4f606626aa9704b2c8194de18de57d8256184cf33b385658668d623'
MODES = (False, True, True, False)
SOURCES = (INPUT, REFERENCE, PARENT, DRIVER, 'tools/reference/doq_views_evidence.py',
           'evidence/s05/resolver-doq-views-rust-68700e9.json',
           'evidence/s05/doq-views-lifecycle/inputs.json', 'tools/reference/runtime_source.py',
           'tools/reference/compare_policy_lists.py', 'tools/reference/compare_resolver_pressure_reuse.py',
           'tools/reference/compare_resolver_cache_admission.py', 'tools/reference/policy_report_wire.py',
           'tools/reference/replay_native_stale_referral.py', 'tools/reference/replay_resolver_service.py',
           'tools/reference/compare_resolver_stale_referral.py', 'tools/reference/compare_resolver_sharing.py',
           'tools/reference/compare_resolver_stale.py',
           'tools/perf/check_route_limits.py', 'tools/perf/profile_forwarding_tls.py')


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def digest(value):
    return type(value) is str and re.fullmatch('[a-f0-9]{64}', value) is not None


def same_json(first, second):
    return json.dumps(first, sort_keys=True, allow_nan=False) == json.dumps(second, sort_keys=True, allow_nan=False)


def source(commit, current=False, parents=None):
    paths = SOURCES
    if parents is not None:
        refs = parent.references(ROOT, parents, dict(daemon=PARENT))
        paths = parent.source_paths((*SOURCES, (PREVIOUS / "inputs.json").relative_to(ROOT).as_posix()), refs)
    # Keep the capture recipe independent of the archive reader.
    if not current:
        from committed_sources import source_digests
        return source_digests(ROOT, commit, paths)

    values = {p: hashlib.sha256(subprocess.check_output(['git', 'show', f'{commit}:{p}'], cwd=ROOT)).hexdigest()
              for p in paths}
    require(all(sha(ROOT / p) == value for p, value in values.items()), 'DoQ producer source is dirty')
    return values


def original():
    inputs = (ROOT / INPUT).read_bytes()
    reference = json.loads((ROOT / REFERENCE).read_bytes())
    require(sha(ROOT / REFERENCE) == '6754686a11687aba89eadd9b8a038bbae7eab1e5f441ed7633eebbfe901b250f',
            'DoQ original capture changed')
    verify_record(reference, inputs)
    require(inputs == (PREVIOUS / 'inputs.json').read_bytes() == (FOLDER / 'inputs.json').read_bytes(), 'DoQ frozen inputs changed')
    return json.loads(inputs), reference


def endpoint(value, host):
    require(type(value) is list and len(value) == 2 and value[0] == host and
            type(value[1]) is int and 0 < value[1] < 65536, 'DoQ physical endpoint differs')
    return value


def normalize(raw):
    spec, reference = original()
    require(type(raw['schema']) is int and raw['schema'] == 1 and type(raw['reuse']) is bool,
            'DoQ profile identity differs')
    for key in ('worker_pid', 'daemon_pid'):
        require(type(raw[key]) is int and raw[key] > 0, 'DoQ process identity missing')
    for key in ('parent_netns', 'worker_netns', 'daemon_netns'):
        require(type(raw[key]) is str and re.fullmatch(r'net:\[\d+\]', raw[key]) is not None,
                'DoQ namespace witness missing')
    require(raw['parent_netns'] != raw['worker_netns'] == raw['daemon_netns'], 'DoQ namespace is not isolated')
    require(same_json(raw['configuration'], spec['forwarding']) and type(raw['exit_code']) is int and raw['exit_code'] == 0,
            'DoQ route configuration or shutdown differs')
    require(digest(raw['certificate_sha256']), 'DoQ certificate digest missing')
    listener = endpoint(raw['listener'], '127.0.0.1')
    expected = [[0], [0], [1], [0], [], [1], []] if raw['reuse'] else [[0], [1], [2], [3], [], [4], []]
    require(len(raw['handshakes']) == (2 if raw['reuse'] else 5), 'DoQ accepted connection count differs')
    for index, event in enumerate(raw['handshakes']):
        require(type(event['connection']) is int and event['connection'] == index and event['alpn'] == 'doq' and
                endpoint(event['local'], '127.0.0.11') == ['127.0.0.11', 53011], 'DoQ handshake identity differs')
        endpoint(event['remote'], '127.0.0.1')
    require(len({tuple(event['remote']) for event in raw['handshakes']}) == len(raw['handshakes']),
            'DoQ connections reused a physical endpoint')
    require(len(raw['clients']) == len(reference['trial']['rows']) == 7, 'DoQ client step missing')
    clients, streams, rows = {}, set(), []
    for index, (seen, frozen) in enumerate(zip(raw['clients'], reference['trial']['rows'], strict=True)):
        host = frozen['client'].split(':')[0]
        address = endpoint(seen['source'], host)
        require(clients.setdefault(host, address) == address and seen['remote'] == listener and
                type(seen['socket_family']) is int and seen['socket_family'] == 2 and
                type(seen['socket_type']) is int and seen['socket_type'] == 2, 'DoQ client socket differs')
        require(type(seen['id']) is int and seen['id'] == frozen['id'] and
                seen['query_hex'] == frozen['query_hex'] and seen['response_hex'] == frozen['response_hex'],
                'DoQ client wire reply differs')
        elapsed = seen['observed_ms']
        require(type(elapsed) in (int, float) and math.isfinite(elapsed) and elapsed >= spec['observation_ms'],
                'DoQ quiet observation window missing')
        require([p['connection'] for p in seen['peers']] == expected[index] and
                len(seen['peers']) == len(frozen['peers']), 'DoQ view connection partition differs')
        peers = []
        for observed, peer in zip(seen['peers'], frozen['peers'], strict=True):
            connection, stream = observed['connection'], observed['stream']
            require(type(connection) is int and type(stream) is int and stream >= 0 and stream % 4 == 0 and
                    (connection, stream) not in streams, 'DoQ stream identity reused or invalid')
            streams.add((connection, stream))
            require(observed['query_hex'] == peer['query_hex'] and observed['response_hex'] == peer['response_hex'],
                    'DoQ peer wire bytes differ')
            peers.append(dict(connection=connection, stream=stream,
                              query_sha256=hashlib.sha256(bytes.fromhex(observed['query_hex'])).hexdigest(),
                              response_sha256=hashlib.sha256(bytes.fromhex(observed['response_hex'])).hexdigest()))
        rows.append(dict(id=seen['id'], client=host, query_sha256=hashlib.sha256(bytes.fromhex(seen['query_hex'])).hexdigest(),
                         response_sha256=hashlib.sha256(bytes.fromhex(seen['response_hex'])).hexdigest(),
                         observed_ms=elapsed, peers=peers))
    return dict(reuse=raw['reuse'], worker_pid=raw['worker_pid'], daemon_pid=raw['daemon_pid'],
                isolated_loopback=True, connections=len(raw['handshakes']), matching_client_replies=7,
                peer_connections_by_step=expected, certificate_sha256=raw['certificate_sha256'], steps=rows)


def validate(report, *, require_current=True):
    spec, reference = original()
    require(set(report) == {'schema', 'case', 'reference_sha256', 'build', 'control', 'runs', 'raw_sha256', 'approval'},
            'DoQ report schema differs')
    build = report['build']; commit = build['source_commit']
    require(type(report['schema']) is int and report['schema'] == 1 and report['case'] == spec['case'] and
            report['reference_sha256'] == sha(ROOT / REFERENCE) and build['source_sha256'] == source(commit, parents=build.get('parents')),
            'DoQ source, case or reference differs')
    require(type(build['runtime_source']) is dict and type(build['runtime_source'].get('schema')) is int,
            'DoQ runtime schema requires an integer')
    validate_runtime_source(build['runtime_source'], ROOT, commit, require_current=require_current)
    refs = parent.references(ROOT, build.get('parents'), dict(daemon=PARENT))
    stock = parent.load_build(ROOT, refs['daemon'], build['source_sha256'])['stock']
    require(same_json(build['stock'], stock), 'DoQ native build parent differs')
    validate_runtime_source(stock['runtime_source'], ROOT, stock['source_commit'], require_current=require_current)
    require(build['aioquic'] == '1.3.0' and build['peer_packages']['aioquic'] == '1.3.0', 'DoQ peer version differs')
    control = report['control']
    archived = json.loads((ROOT / 'evidence/s05/resolver-doq-views-rust-68700e9.json').read_bytes())
    require(control['source_commit'] == (commit if build.get('parents') is not None else CONTROL_COMMIT) and control['driver_sha256'] == hashlib.sha256(
        subprocess.check_output(['git', 'show', f'{control["source_commit"]}:{DRIVER}'], cwd=ROOT)).hexdigest() and
        same_json(control['summary'], {**archived, 'daemon_sha256': stock['binary_sha256']}),
        'DoQ unchanged-driver control differs')
    require(len(report['runs']) == 8 and [r['reuse'] for r in report['runs']] == list(MODES) * 2,
            'DoQ repeated matrix missing')
    names = {f'{repeat}/{index}.json' for repeat in range(2) for index in range(4)}
    names |= {f'{repeat}.{kind}' for repeat in range(2) for kind in ('stdout', 'stderr')}
    names |= {f'{repeat}/certificate.pem' for repeat in range(2)}
    if build.get('parents') is not None:
        names |= {'control.stdout', 'control.stderr'}
    require(set(report['raw_sha256']) == names and all(digest(v) for v in report['raw_sha256'].values()),
            'DoQ raw inventory differs')
    daemons, workers = set(), []
    for index, row in enumerate(report['runs']):
        require(row['raw_sha256'] == report['raw_sha256'][f'{index // 4}/{index % 4}.json'], 'DoQ raw trace reference differs')
        require(type(row['daemon_pid']) is int and row['daemon_pid'] > 0 and row['daemon_pid'] not in daemons and
                type(row['worker_pid']) is int and row['worker_pid'] > 0 and row['isolated_loopback'] is True,
                'DoQ daemon identity reused or namespace missing')
        daemons.add(row['daemon_pid']); workers.append(row['worker_pid'])
        require(type(row['reuse']) is bool and type(row['matching_client_replies']) is int and
                row['matching_client_replies'] == 7 and len(row['steps']) == 7 and
                type(row['connections']) is int and row['connections'] == (2 if row['reuse'] else 5) and
                digest(row['certificate_sha256']) and
                same_json(row['peer_connections_by_step'], [[0], [0], [1], [0], [], [1], []] if row['reuse']
                          else [[0], [1], [2], [3], [], [4], []]),
                'DoQ measured connection or reply totals differ')
        streams = set()
        for step, (seen, expected) in enumerate(zip(row['steps'], reference['trial']['rows'], strict=True)):
            require(type(seen['id']) is int and seen['id'] == expected['id'] and
                    seen['client'] == expected['client'].split(':')[0] and
                    all(seen[key + '_sha256'] == hashlib.sha256(bytes.fromhex(expected[key + '_hex'])).hexdigest()
                        for key in ('query', 'response')) and
                    type(seen['observed_ms']) in (int, float) and math.isfinite(seen['observed_ms']) and
                    seen['observed_ms'] >= spec['observation_ms'], 'DoQ normalized client observation differs')
            require(len(seen['peers']) == len(expected['peers']) and
                    [p['connection'] for p in seen['peers']] == row['peer_connections_by_step'][step],
                    'DoQ normalized peer work differs')
            for peer, frozen in zip(seen['peers'], expected['peers'], strict=True):
                connection, stream = peer['connection'], peer['stream']
                require(type(connection) is int and type(stream) is int and stream >= 0 and stream % 4 == 0 and
                        (connection, stream) not in streams, 'DoQ normalized stream identity differs')
                streams.add((connection, stream))
                require(all(peer[key + '_sha256'] == hashlib.sha256(bytes.fromhex(frozen[key + '_hex'])).hexdigest()
                            for key in ('query', 'response')), 'DoQ normalized peer observation differs')
    require(len(set(workers[:4])) == len(set(workers[4:])) == 1 and workers[0] != workers[4] and
            not daemons.intersection(workers), 'DoQ worker identity reused')
    require(report['approval'] == 'pending independent review', 'DoQ approval fabricated')
    return len(daemons)


def audit(work):
    report = json.loads((work / 'report.json').read_bytes()); validate(report)
    for name, checksum in report['raw_sha256'].items():
        require(sha(work / name) == checksum, 'DoQ raw record changed')
    for index, row in enumerate(report['runs']):
        raw = json.loads((work / f'{index // 4}/{index % 4}.json').read_bytes())
        require(same_json(row, normalize(raw) | dict(raw_sha256=sha(work / f'{index // 4}/{index % 4}.json'))),
                'DoQ normalized trace differs from raw bytes')
        require(raw['certificate_sha256'] == sha(work / f'{index // 4}/certificate.pem'), 'DoQ peer certificate changed')
    for repeat in range(2):
        require(same_json(json.loads((work / f'{repeat}.stdout').read_bytes()), report['control']['summary']),
                'DoQ raw summary differs from control')
    stock = Path((work / 'stock.path').read_text().strip())
    require(same_json(json.loads((stock / 'build-record.json').read_bytes()), report['build']['stock']) and
            sha(stock / 'tdnsd') == report['build']['stock']['binary_sha256'] and
            sha(stock / 'build.log') == report['build']['stock']['build_log_sha256'] and
            sha(stock / 'artifacts.jsonl') == report['build']['stock']['artifact_sha256'], 'DoQ stock build changed')
    return len(report['runs'])


def collect(work, peer_python, stock):
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    import verify_waiter_deadlines as paired
    require(paired.verify() == 32, 'DoQ current build parent is not qualified')
    refs = dict(daemon=parent.reference(ROOT, paired.FOLDER / 'report.json'))
    sources = source(commit, current=True, parents=refs); runtime = capture_runtime_source(ROOT, commit)
    build = json.loads((stock / 'build-record.json').read_bytes())
    require(sha(stock / 'tdnsd') == build['binary_sha256'], 'DoQ daemon changed')
    packages = json.loads(subprocess.check_output([str(peer_python), '-c',
        'import importlib.metadata,json;print(json.dumps({d.metadata["Name"].lower():d.version for d in importlib.metadata.distributions()}))'], text=True))
    work.mkdir(); (work / 'stock.path').write_text(str(stock) + '\n')
    with (work / 'control.stdout').open('w') as out, (work / 'control.stderr').open('w') as err:
        subprocess.run(['unshare', '-Urn', str(peer_python), '-B', str(ROOT / DRIVER), str(stock / 'tdnsd')],
                       cwd=ROOT, stdout=out, stderr=err, timeout=60, check=True,
                       env=os.environ | dict(TDNS_STALE_PARENT_NETNS=os.readlink('/proc/self/ns/net')))
    control_summary = json.loads((work / 'control.stdout').read_bytes())
    record = dict(schema=1, case=original()[0]['case'], reference_sha256=sha(ROOT / REFERENCE),
                  build=dict(source_commit=commit, source_sha256=sources, runtime_source=runtime, stock=build, parents=refs,
                             aioquic=packages['aioquic'], peer_packages=packages),
                  control=dict(source_commit=commit, driver_sha256=sources[DRIVER], summary=control_summary),
                  runs=[], raw_sha256={name: sha(work / name) for name in ('control.stdout', 'control.stderr')},
                  approval='pending independent review')
    for repeat in range(2):
        folder = work / str(repeat)
        with (work / f'{repeat}.stdout').open('w') as out, (work / f'{repeat}.stderr').open('w') as err:
            subprocess.run(['unshare', '-Urn', str(peer_python), '-B', str(ROOT / DRIVER), str(stock / 'tdnsd'),
                            '--record-dir', str(folder)], cwd=ROOT, stdout=out, stderr=err, timeout=60, check=True,
                           env=os.environ | dict(TDNS_STALE_PARENT_NETNS=os.readlink('/proc/self/ns/net')))
        require(same_json(json.loads((work / f'{repeat}.stdout').read_bytes()), control_summary),
                'DoQ recording observer changed common-input outcome')
        for name in (f'{repeat}.stdout', f'{repeat}.stderr', f'{repeat}/certificate.pem'):
            record['raw_sha256'][name] = sha(work / name)
        for index in range(4):
            path = folder / f'{index}.json'; checksum = sha(path)
            record['raw_sha256'][f'{repeat}/{index}.json'] = checksum
            record['runs'].append(normalize(json.loads(path.read_bytes())) | dict(raw_sha256=checksum))
    validate(record)
    (work / 'report.json').write_text(json.dumps(record, indent=2) + '\n')
    return audit(work)


def verify_archive():
    from reviewed_evidence import verify_group
    verify_group(ROOT, [ARCHIVE_FOLDER / 'inputs.json', ARCHIVE_FOLDER / 'report.json'], ARCHIVE_SHA, 'recorded DoQ view replay')
    return validate(json.loads((ARCHIVE_FOLDER / 'report.json').read_bytes()), require_current=False)


def verify(*, require_current=True):
    require(type(require_current) is bool, 'DoQ view qualification mode must be boolean')
    from reviewed_evidence import verify_group
    require(verify_archive() == 8, 'DoQ archived matrix incomplete')
    for folder, digest in (
            (PREVIOUS, PREVIOUS_SHA), (ACCOUNTING, ACCOUNTING_SHA), (MATERIAL, MATERIAL_SHA),
            (REFRESHED, REFRESHED_SHA), (PRIOR_RUNTIME, PRIOR_RUNTIME_SHA),
            (PRE_RESOURCE, PRE_RESOURCE_SHA),
            (PRE_TTL, PRE_TTL_SHA),
            (PRE_EXPIRY, PRE_EXPIRY_SHA), (PRE_Q046, PRE_Q046_SHA),
            (PRE_SHUTDOWN, PRE_SHUTDOWN_SHA), (PRE_RELOAD, PRE_RELOAD_SHA), (PRE_ADMISSION, PRE_ADMISSION_SHA),
            (PRE_DESCRIPTORS, PRE_DESCRIPTORS_SHA),
            (PRE_TARGET_MASK, PRE_TARGET_MASK_SHA),
            (PRE_DOH_SESSIONS, PRE_DOH_SESSIONS_SHA),
            (PRE_DOH_WRITE, PRE_DOH_WRITE_SHA),
            (PRE_API_DOCS, PRE_API_DOCS_SHA),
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
    require(GROUP_SHA is not None, 'DoQ lifecycle replay not qualified')
    verify_group(ROOT, [FOLDER / 'inputs.json', FOLDER / 'report.json'], GROUP_SHA, 'DoQ lifecycle view replay')
    return validate(json.loads((FOLDER / 'report.json').read_bytes()), require_current=require_current)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--collect', type=Path); parser.add_argument('--peer-python', type=Path)
    parser.add_argument('--stock', type=Path)
    parser.add_argument('--audit', type=Path)
    args = parser.parse_args()
    if args.collect:
        require(all(p is not None for p in (args.peer_python, args.stock)), 'DoQ capture inputs missing')
        print(collect(args.collect.resolve(), args.peer_python.absolute(), args.stock.resolve()),
              'DoQ daemon processes captured and raw-audited')
    elif args.audit:
        print(audit(args.audit.resolve()), 'DoQ daemon processes raw-audited')
    else:
        print(verify(), 'current-source DoQ daemon processes verified; independent review remains open')
