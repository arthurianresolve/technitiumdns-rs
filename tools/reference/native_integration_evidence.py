"""Retain source-bound S06 routing and referral packets without changing expected results."""

import argparse
import contextlib
import hashlib
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
import runpy

import evidence_parent as parent

from capture_process import run_trial
from compare_policy_lists import require
from compare_authority import response as decode_response
import compare_native_routes as routes_check
import compare_referral as referrals_check
import replay_authority as wire
import replay_native_routes as routes
import replay_referral as referrals
import replay_resolver_service as service
from replay_native_stale_referral import require_isolated_namespace
from runtime_source import capture_runtime_source, validate_runtime_source

ROOT = Path(__file__).resolve().parents[2]
ARCHIVE_FOLDER = ROOT / 'evidence/s06/native-integration-lifecycle'
ARCHIVE_SHA = '7e2898df4936da76c75ba550280fd9c9b830e290d79a7ca2c98bcf1bf182400f'
PREVIOUS = ROOT / 'evidence/s06/native-integration-admission-refresh'
ACCOUNTING = ROOT / 'evidence/s06/native-integration-accounting-refresh'
MATERIAL = ROOT / 'evidence/s06/native-integration-material-refresh'
REFRESHED = ROOT / 'evidence/s06/native-integration-f698fba4'
REFRESHED_SHA = 'd170e384bdbe3258f668083fb2b45379c2e09f66965b4255463586e2d5ac2e4d'
PRIOR_RUNTIME = ROOT / 'evidence/s06/native-integration-4fc0c7d8'
PRIOR_RUNTIME_SHA = '7c330e43f78eb31f24182a146b0687aca5e93c6d16ec03c975198ea709313e60'
PRE_RESOURCE = ROOT / 'evidence/s06/native-integration-74d2b654'
PRE_RESOURCE_SHA = 'a11f40503deeb49c802a81f14047972dc99e510701cd523bdc21ed4eee8c398d'
PRE_TTL = ROOT / 'evidence/s06/native-integration-57dc821a'
PRE_TTL_SHA = '3a5c001a6e3b2e15a7d9526dcfdd8289a2038f1186205d52abf428a0d02d5a0e'
PRE_EXPIRY = ROOT / 'evidence/s06/native-integration-a0e0db54'
PRE_EXPIRY_SHA = '5cd30a0782cdff25058da7e56443c7ac8c9dde8286b93c633f41558f5aec146a'
PRE_Q046 = ROOT / 'evidence/s06/native-integration-1024c3eb'
PRE_Q046_SHA = '72526aab6bf3b1f41744ec99f96bbb5ab11d781f229f3b0a037d8f857efce52d'
PRE_SHUTDOWN = ROOT / 'evidence/s06/native-integration-68dc24e0'
PRE_SHUTDOWN_SHA = '595566872d2a7baa818e7951e12aa23657e5621900e2f132c31af2c9c2b11771'
PRE_RELOAD = ROOT / 'evidence/s06/native-integration-1ae0e49c'
PRE_RELOAD_SHA = 'ff5b5ddd9ce5220ac97b83b1aca2521dcfce813ab18f3a13c7042d3df65d619b'
PRE_ADMISSION = ROOT / 'evidence/s06/native-integration-1029825c'
PRE_ADMISSION_SHA = 'ffabf2486adf56371de04957b8cc0e67c2da659d2cd626db3dadacd470d35d82'
PRE_DESCRIPTORS = ROOT / 'evidence/s06/native-integration-6952ac57'
PRE_DESCRIPTORS_SHA = '8a82a2661dbab4c0945a0b92e70f152b2051bfc77d17dc88b0ab9e28c4dbd9c4'
PRE_TARGET_MASK = ROOT / 'evidence/s06/native-integration-636825e2'
PRE_TARGET_MASK_SHA = '74503b08ce55f538c735ff279c24e020a6b2c881cbcfba1214c44e68840ffbb2'
PRE_DOH_SESSIONS = ROOT / 'evidence/s06/native-integration-1f1f9700'
PRE_DOH_SESSIONS_SHA = 'be803ff348ae0ea33492cea68c78601e92fdc0aac09314761391522e4637ae08'
PRE_DOH_WRITE = ROOT / 'evidence/s06/native-integration-d6f56980'
PRE_DOH_WRITE_SHA = '3d6e37a1637b97d7e6a716616849f86466a80e15271b2c4c7a69abbca50f548e'
PRE_API_DOCS = ROOT / 'evidence/s06/native-integration-4a8358b3'
PRE_API_DOCS_SHA = '549628436a4f1a161ed11d388ff84646f6157112751a2c7b0a8c4aebd1b08443'
PRE_SCHEMA_SIX = ROOT / 'evidence/s06/native-integration-228c44ed'
PRE_SCHEMA_SIX_SHA = '1c6dc412c4919fcb30e5fe5252ba73639641cb90e3ece18079f6e90cbce1bb85'
PRE_SCHEMA_SEVEN = ROOT / 'evidence/s06/native-integration-732b59a2'
PRE_SCHEMA_SEVEN_SHA = '729860c226eac06d50bb3d050283d765fd3114d2316d5539d7cc8eb2766e17e0'
PRE_ACCOUNTING = ROOT / 'evidence/s06/native-integration-eae66e9d'
PRE_ACCOUNTING_SHA = 'd1e676be3f0fe407c3b405668d9adfc3458ae6e625af845d3236afc9d658571b'
PRE_HTTPS_ORIGIN = ROOT / 'evidence/s06/native-integration-f0e77236'
PRE_HTTPS_ORIGIN_SHA = '51ed2146c946b348bbc6f7a87ec1fe1bc5866afeaa2e428a99237cd31475bdf9'
PRE_DOH_BODY = ROOT / 'evidence/s06/native-integration-0f904f94'
PRE_DOH_BODY_SHA = '4ce3767b65c297167578cd1064e48519287dbf0bad6d28579b1b8e7a7628e7cc'
PRE_DNSCRYPT_OWNERSHIP = ROOT / 'evidence/s06/native-integration-1c08325c'
PRE_DNSCRYPT_OWNERSHIP_SHA = '624bf8587a10eee7b537ed8034a598c126fd512fabb8162dcc13e75860fe7444'
PRE_PERSISTENCE = ROOT / 'evidence/s06/native-integration-873b419e'
PRE_PERSISTENCE_SHA = 'b6722b92684264924a6bb4592b66522468ad17daa56557535f111b368a0631e3'
PRE_MULTI_PEER = ROOT / 'evidence/s06/native-integration-22cc80b7'
PRE_MULTI_PEER_SHA = '89b6b25e76741462ec458559472cb00b9520956d4af50c11c64ad42b6a06dd57'
PRE_NATIVE_QUIC = ROOT / 'evidence/s06/native-integration-dbf58b30'
PRE_NATIVE_QUIC_SHA = '9de028e2b0c0d346e1e3a23d3776d3e2f26b7184d791dd04d82e2aedc55d6eb8'
PRE_AAAA = ROOT / 'evidence/s06/native-integration-bc33404c'
PRE_AAAA_SHA = '8de975291bfb5dd2e8506e7c0ecefb256de27d3347cbc1a4a67281d8d6ac3d35'
PRE_REPORT_TEST = ROOT / 'evidence/s06/native-integration-222b621d'
PRE_REPORT_TEST_SHA = '4b2468ba8f0cffe0a800acce52ffcdfe0894ba3eea9e1e958ed70dfeb81a4017'
PRE_INDEXED_CACHE = ROOT / 'evidence/s06/native-integration-266af6cb'
PRE_INDEXED_CACHE_SHA = '9238e7fee1e4ceea24132a3e00ea7dd3b99b5e8a508110aa6c05026c4de059a2'
PREVIOUS_SOURCE = ROOT / 'evidence/s06/native-integration-eca66a1b'
PREVIOUS_SOURCE_SHA = 'ca2ed6ba658b5fa75296a252a94b49918fbb9717a5460e7ce8c325c7a2113466'
FOLDER = ROOT / 'evidence/s06/native-integration-5751d66b'
PARENT = 'evidence/s05/waiter-deadlines-encrypted-refresh/report.json'
SELF = 'tools/reference/native_integration_evidence.py'
PREVIOUS_SHA = 'f2190040359f419a8b8467c0758fb0e87458a97177c12364e737a18a7a4deafc'
ACCOUNTING_SHA = '1eaefe9e1faeea251d97ac8529df1e1fb0b07fbc24fa4553aa3140381521a0ab'
MATERIAL_SHA = 'cdc7bcf04dd4ebbf95c42e57c4322c8c8980de7530dc18536109781ddd5318f3'
GROUP_SHA = '135e771b8029cd84a306879b0a88c86490d9065fd2c29a82fabe781927c98ca7'
CONTROL_COMMIT = '4402e2e5f6762d2e64f6503d07888fa23d2c663b'
PROFILES = ('routes', 'referrals', 'routes', 'referrals')
SOURCES = (SELF, PARENT,
           'evidence/s06/native-routes-reference.json', 'evidence/s06/referral-reference.json',
           'tools/reference/compare_native_routes.py', 'tools/reference/compare_referral.py',
           'tools/reference/replay_native_routes.py', 'tools/reference/replay_referral.py',
           'tools/reference/replay_authority.py', 'tools/reference/replay_resolver_service.py',
           'tools/reference/compare_authority.py', 'tools/reference/policy_report_wire.py',
           'tools/reference/compare_policy_lists.py', 'tools/reference/capture_process.py',
           'tools/reference/runtime_source.py', 'tools/reference/replay_native_stale_referral.py',
           'tools/reference/compare_resolver_sharing.py', 'tools/reference/compare_resolver_stale.py')


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def same(a, b):
    return json.dumps(a, sort_keys=True, allow_nan=False) == json.dumps(b, sort_keys=True, allow_nan=False)


def source(commit, current=False, parents=None):
    paths = SOURCES
    if parents is not None:
        refs = parent.references(ROOT, parents, dict(daemon=PARENT))
        paths = parent.source_paths(SOURCES, refs)
    # Keep the capture recipe independent of the archive reader.
    if not current:
        from committed_sources import source_digests
        return source_digests(ROOT, commit, paths)

    values = {p: hashlib.sha256(subprocess.check_output(['git', 'show', f'{commit}:{p}'], cwd=ROOT)).hexdigest()
              for p in paths}
    require(all(sha(ROOT / p) == value for p, value in values.items()), 'native integration producer is dirty')
    return values


def expected(suite):
    if suite == 'routes':
        original = routes_check.verify()
        pairs = [{k: v for k, v in row.items() if k not in ('app', 'dispatch', 'cached')} for row in original['pairs']]
        return dict(pairs=pairs, impact=original['impact'], upstream_do=[dict(id=r['id'], peer=r['peer'], do=True)
                                                                      for r in pairs if r['peer']])
    require(suite == 'referrals', 'unknown native integration suite')
    return [dict(bound=bound, **referrals_check.expected(row, bound=bound))
            for bound in (False, True) for row in referrals_check.verify()]


def result(suite, rows):
    if suite == 'routes':
        pairs = routes_check.normalize(rows)
        routes_check.match(routes_check.verify(), pairs)
        return dict(pairs=pairs, impact=routes_check.summarize(pairs), upstream_do=[
            dict(id=row['id'], peer=event['peer'], do=routes_check.observed_do(event, row['name']))
            for row in rows for event in row['upstream']])
    referrals_check.compare_profiles(referrals_check.verify(), rows)
    return [dict(bound=bound, **row) for bound, profile in ((False, rows[:32]), (True, rows[32:]))
            for row in referrals_check.normalize(profile)]


def worker(suite, binary):
    require_isolated_namespace()
    module = routes if suite == 'routes' else referrals
    daemons, receipts, quiet = [], [], []
    original_response = wire.respond

    def response_observer(kind):
        def respond(*args, **kwargs):
            return original_response(*args, **kwargs, observer=lambda event: receipts.append(dict(kind=kind, **event)))
        return respond

    @contextlib.contextmanager
    def tracked_daemon(peer, **kwargs):
        processes = []; event = None
        try:
            with service.daemon(peer, processes=processes, binary=binary, **kwargs) as value:
                child, = processes
                event = dict(pid=child.pid, netns=os.readlink(f'/proc/{child.pid}/ns/net'),
                             listener=list(value[1]), configuration=kwargs)
                daemons.append(event)
                yield value
        finally:
            if event is not None:
                event['exit_code'] = child.returncode

    def tracked_exchange(*args, **kwargs):
        return wire.exchange(*args, **kwargs, observer=quiet.append)

    wire.respond = response_observer('transaction')
    referrals.respond = response_observer('probe')
    module.daemon = tracked_daemon
    module.exchange = tracked_exchange
    raw = dict(schema=1, suite=suite, worker_pid=os.getpid(), parent_netns=os.environ['TDNS_STALE_PARENT_NETNS'],
               netns=os.readlink('/proc/self/ns/net'), completed=False, daemons=daemons, receipts=receipts, quiet=quiet, rows=[])
    try:
        iterator = routes.capture() if suite == 'routes' else (
            row for bound in (False, True) for row in referrals.capture(bound=bound))
        for row in iterator:
            raw['rows'].append(row)
        raw['completed'] = True
    finally:
        print('native-integration-observation ' + json.dumps(raw), flush=True)
    normalize(raw)


def endpoint(value, host):
    require(type(value) is list and len(value) == 2 and value[0] == host and
            type(value[1]) is int and 0 < value[1] < 65536, 'native integration endpoint differs')


def normalize(raw):
    suite = raw['suite']; require(suite in PROFILES and type(raw['schema']) is int and raw['schema'] == 1 and
                                 raw['completed'] is True,
                                 'native integration profile differs')
    require(type(raw['worker_pid']) is int and raw['worker_pid'] > 0, 'native integration worker missing')
    require(all(type(raw[k]) is str and re.fullmatch(r'net:\[\d+\]', raw[k]) for k in ('netns', 'parent_netns')) and
            raw['netns'] != raw['parent_netns'], 'native integration namespace is not isolated')
    require(len(raw['daemons']) == (11 if suite == 'routes' else 8), 'native integration daemon missing')
    actors = []
    for event in raw['daemons']:
        require(type(event['pid']) is int and event['pid'] > 0 and event['pid'] not in actors and
                event['netns'] == raw['netns'] and type(event['exit_code']) is int and event['exit_code'] == 0,
                'native integration daemon identity or shutdown differs')
        endpoint(event['listener'], '127.0.0.1'); actors.append(event['pid'])
        require(type(event['configuration']) is dict and type(event['configuration'].get('views')) is list and
                bool(event['configuration']['views']),
                'native integration route configuration missing')
    require(len(raw['rows']) == len(raw['quiet']) == (161 if suite == 'routes' else 64), 'native integration packet matrix missing')
    for row, window in zip(raw['rows'], raw['quiet'], strict=True):
        require(type(window['id']) is int and window['id'] == row['id'] and
                type(window['quiet_ms']) in (int, float) and math.isfinite(window['quiet_ms']) and
                window['quiet_ms'] >= wire.QUIET_MS, 'native integration quiet observation missing')
    actual = result(suite, raw['rows'])
    require(same(actual, expected(suite)), 'native integration original result or native DO policy differs')
    transactions = [r for r in raw['receipts'] if r['kind'] == 'transaction']
    events = [event for row in raw['rows'] for event in row['upstream']]
    require(len(transactions) == len(events), 'native integration peer receipt missing')
    for receipt, event in zip(transactions, events, strict=True):
        require(same({k: receipt[k] for k in ('peer', 'query_hex', 'response_hex')}, event),
                'native integration peer packet receipt differs')
    probes = [r for r in raw['receipts'] if r['kind'] == 'probe']
    require(len(probes) == (0 if suite == 'routes' else 2) and len(raw['receipts']) == len(probes) + len(transactions),
            'native integration child observer control missing')
    for receipt in raw['receipts']:
        child = receipt['peer'] == 'child'
        endpoint(receipt['source'], '127.0.0.1')
        endpoint(receipt['destination'], referrals.CHILD_IP if child else '127.0.0.1')
        require(not child or receipt['destination'][1] == 53, 'native integration child port differs')
        require(type(receipt['sent_bytes']) is int and receipt['sent_bytes'] == len(bytes.fromhex(receipt['response_hex'])),
                'native integration peer send differs')
    for probe in probes:
        require(probe['peer'] == 'child' and bytes.fromhex(probe['query_hex']) ==
                wire.query(referrals.FIRST - 1, referrals.CHILD, 1, 0) and
                decode_response(probe, referrals.CHILD, 1, 0) ==
                ['8400', [f'{referrals.CHILD}. 60 IN A {referrals.PEERS["child"]}'], [], []],
                'native integration child probe differs')
    return dict(suite=suite, worker_pid=raw['worker_pid'], daemon_pids=actors, isolated_loopback=True,
                client_replies=len(raw['rows']), result=actual,
                quiet_ms=[r['quiet_ms'] for r in raw['quiet']], peer_receipts=len(transactions),
                child_probe_controls=len(probes), configurations_sha256=[
                    hashlib.sha256(json.dumps(e['configuration'], sort_keys=True).encode()).hexdigest() for e in raw['daemons']])


def read_raw(path):
    row, = [json.loads(line.removeprefix('native-integration-observation ')) for line in path.read_text().splitlines()
            if line.startswith('native-integration-observation ')]
    return normalize(row)


def validate(report, *, require_current=True):
    require(set(report) == {'schema', 'build', 'runs', 'control', 'approval'} and type(report['schema']) is int and
            report['schema'] == 1, 'native integration report schema differs')
    build = report['build']; commit = build['source_commit']
    require(build['source_sha256'] == source(commit, parents=build.get('parents')) and type(build['runtime_source'].get('schema')) is int,
            'native integration source identity differs')
    validate_runtime_source(build['runtime_source'], ROOT, commit, require_current=require_current)
    refs = parent.references(ROOT, build.get('parents'), dict(daemon=PARENT))
    stock = parent.load_build(ROOT, refs['daemon'], build['source_sha256'])['stock']
    require(same(build['stock'], stock), 'native integration stock build parent differs')
    validate_runtime_source(stock['runtime_source'], ROOT, stock['source_commit'], require_current=require_current)
    require(len(report['runs']) == 4 and [r['suite'] for r in report['runs']] == list(PROFILES), 'native integration repeated suites missing')
    actors = set()
    for run in report['runs']:
        suite = run['suite']; count = 161 if suite == 'routes' else 64
        require(same(run['result'], expected(suite)) and run['isolated_loopback'] is True and
                type(run['client_replies']) is int and run['client_replies'] == count and
                len(run['daemon_pids']) == len(run['configurations_sha256']) == (11 if suite == 'routes' else 8),
                'native integration measured replies or cases differ')
        for value in [run['worker_pid'], *run['daemon_pids']]:
            require(type(value) is int and value > 0 and value not in actors, 'native integration process identity reused')
            actors.add(value)
        require(len(run['quiet_ms']) == count and all(type(v) in (int, float) and math.isfinite(v) and v >= wire.QUIET_MS
                for v in run['quiet_ms']), 'native integration quiet window differs')
        require(type(run['child_probe_controls']) is int and run['child_probe_controls'] == (0 if suite == 'routes' else 2) and
                type(run['peer_receipts']) is int and run['peer_receipts'] ==
                (73 if suite == 'routes' else sum(len(r['peers']) for r in expected(suite))), 'native integration peer controls differ')
        require(all(type(v) is str and re.fullmatch('[a-f0-9]{64}', v) for v in [run['raw_sha256'], *run['configurations_sha256']]),
                'native integration raw digest missing')
    control = report['control']
    require(control['source_commit'] == (commit if build.get('parents') is not None else CONTROL_COMMIT) and
            set(control['results']) == set(control['raw_sha256']) == {'routes', 'referrals'} and
            all(same(control['results'][s], expected(s)) and type(control['raw_sha256'][s]) is str and
                re.fullmatch('[a-f0-9]{64}', control['raw_sha256'][s]) for s in ('routes', 'referrals')),
            'native integration unchanged-driver control differs')
    require(report['approval'] == 'pending independent review', 'native integration approval fabricated')
    return 38


def audit(work, *, require_current=True):
    report = json.loads((work / 'report.json').read_bytes())
    if not require_current:
        verify_archive()
        require(same(report, json.loads((ARCHIVE_FOLDER / 'report.json').read_bytes())), 'native integration archive substituted')
    validate(report, require_current=require_current)
    for index, row in enumerate(report['runs']):
        path = work / f'{index}.log'
        require(sha(path) == row['raw_sha256'] and same(row, read_raw(path) | dict(raw_sha256=sha(path))),
                'native integration raw packets or provenance differ')
    stock = Path((work / 'stock.path').read_text().strip())
    require(same(json.loads((stock / 'build-record.json').read_bytes()), report['build']['stock']) and
            sha(stock / 'tdnsd') == report['build']['stock']['binary_sha256'] and
            sha(stock / 'build.log') == report['build']['stock']['build_log_sha256'] and
            sha(stock / 'artifacts.jsonl') == report['build']['stock']['artifact_sha256'], 'native integration actual build differs')
    control = work if report['build'].get('parents') is not None else Path((work / 'control.path').read_text().strip())
    for suite in ('routes', 'referrals'):
        path = control / f'{suite}-control.jsonl'
        require(sha(path) == report['control']['raw_sha256'][suite] and
                same(result(suite, [json.loads(line) for line in path.read_text().splitlines()]), report['control']['results'][suite]),
                'native integration original control log differs')
    return 38


def collect(work, stock):
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    import verify_waiter_deadlines as paired
    require(paired.verify() == 32, 'native integration current build parent is not qualified')
    refs = dict(daemon=parent.reference(ROOT, paired.FOLDER / 'report.json'))
    sources = source(commit, current=True, parents=refs); runtime = capture_runtime_source(ROOT, commit)
    build = json.loads((stock / 'build-record.json').read_bytes())
    require(sha(stock / 'tdnsd') == build['binary_sha256'], 'native integration binary changed')
    work.mkdir(); (work / 'stock.path').write_text(str(stock) + '\n')
    controls, control_hashes = {}, {}
    for suite in ('routes', 'referrals'):
        path = work / f'{suite}-control.jsonl'
        run_trial(['env', 'TDNS_STALE_PARENT_NETNS=' + os.readlink('/proc/self/ns/net'), 'unshare', '-Urn', sys.executable,
                   '-B', str(ROOT / SELF), '--control-worker', suite, '--binary', str(stock / 'tdnsd')],
                  cwd=ROOT, log=path, timeout=60)
        rows = [json.loads(line) for line in path.read_text().splitlines()]
        controls[suite] = result(suite, rows)
        control_hashes[suite] = sha(path)
    report = dict(schema=1, build=dict(source_commit=commit, source_sha256=sources, runtime_source=runtime, stock=build, parents=refs),
                  control=dict(source_commit=commit, results=controls, raw_sha256=control_hashes),
                  runs=[], approval='pending independent review')
    for index, suite in enumerate(PROFILES):
        path = work / f'{index}.log'
        run_trial(['env', 'TDNS_STALE_PARENT_NETNS=' + os.readlink('/proc/self/ns/net'), 'unshare', '-Urn', sys.executable,
                   '-B', str(ROOT / SELF), '--worker', suite, '--binary', str(stock / 'tdnsd')], cwd=ROOT, log=path, timeout=60)
        report['runs'].append(read_raw(path) | dict(raw_sha256=sha(path)))
    validate(report); (work / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    return audit(work)


def verify(*, require_current=True):
    require(type(require_current) is bool, 'native integration qualification mode must be boolean')
    from reviewed_evidence import verify_group
    require(verify_archive() == 38, 'native integration archived matrix incomplete')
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
        verify_group(ROOT, [report], digest, folder.name)
        require(validate(json.loads(report.read_bytes()), require_current=False) == 38,
                f'archived {folder.name} matrix incomplete')
    require(GROUP_SHA is not None, 'native integration lifecycle replay not qualified')
    verify_group(ROOT, [FOLDER / 'report.json'], GROUP_SHA, 'native integration lifecycle replay')
    return validate(json.loads((FOLDER / 'report.json').read_bytes()), require_current=require_current)


def verify_archive():
    from reviewed_evidence import verify_group
    verify_group(ROOT, [ARCHIVE_FOLDER / 'report.json'], ARCHIVE_SHA, 'recorded native integration lifecycle replay')
    return validate(json.loads((ARCHIVE_FOLDER / 'report.json').read_bytes()), require_current=False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--control-worker', choices=('routes', 'referrals'))
    parser.add_argument('--worker', choices=('routes', 'referrals')); parser.add_argument('--binary', type=Path)
    parser.add_argument('--collect', type=Path); parser.add_argument('--stock', type=Path)
    parser.add_argument('--audit', type=Path)
    parser.add_argument('--audit-archive', type=Path); parser.add_argument('--verify-archive', action='store_true')
    args = parser.parse_args()
    if args.control_worker:
        require(args.binary is not None, 'supply a frozen daemon'); require_isolated_namespace()
        driver = ROOT / 'tools/reference' / ('replay_native_routes.py' if args.control_worker == 'routes' else 'replay_referral.py')
        sys.argv = [str(driver), str(args.binary.resolve())]
        runpy.run_path(str(driver), run_name='__main__')
    elif args.worker:
        require(args.binary is not None, 'supply a frozen daemon'); worker(args.worker, args.binary.resolve())
    elif args.collect:
        require(args.stock is not None, 'supply frozen build parent')
        print(collect(args.collect.resolve(), args.stock.resolve()), 'native integration daemons captured and audited')
    elif args.audit:
        print(audit(args.audit.resolve()), 'native integration raw daemons audited')
    elif args.audit_archive:
        print(audit(args.audit_archive.resolve(), require_current=False), 'recorded native integration raw daemons audited')
    elif args.verify_archive:
        print(verify_archive(), 'recorded native integration daemons verified; no current-source credit')
    else:
        print(verify(), 'current-source native integration daemons verified; independent review remains open')
