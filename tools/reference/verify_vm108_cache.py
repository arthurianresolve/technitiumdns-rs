"""Verify the frozen VM108 pressure schedule, build identities and ID-wrap controls."""

from dataclasses import dataclass
import hashlib
import json
import math
from pathlib import Path
import re
import subprocess

from compare_policy_lists import require
from compare_resolver_validation import same_record
from reviewed_evidence import verify_group
from runtime_source import runtime_objects
from runtime_qualification import qualify_runtime_source as validate_runtime_source


ROOT = Path(__file__).resolve().parents[2]
FOLDER = ROOT / 'evidence/s15/vm108-cache-qualification'
ARCHIVE_SHA = 'd7e61e35d0a0bb526788ff98924175f03a0c517850e1ee322558653384bd2aa2'


@dataclass(frozen=True)
class Replay:
    revision: str
    measurements_sha256: str
    build_sha256: str

    @property
    def folder(self):
        return ROOT / f'evidence/s15/vm108-cache-{self.revision}'

    @property
    def build(self):
        return ROOT / f'evidence/s05/integrated-forwarder-{self.revision}/build.json'


PRE_LIFETIME = Replay(
    '608c18b5',
    '856a273d929b1a8ecdc020f09e6e07756e417dd63ebf485ca4d6c268758a2106',
    'd9c9aae580aac65e3a3f2aeac234c30a70e056ebcc9895e3415f0c8295c324da',
)
PRE_EXPIRY = Replay(
    'd91aae8d',
    '672c62e31438e55225f969e1a664c92f212b0c8c93a705b110c499e7b554de9a',
    '45c2a5e27b4a596980b3747f38afbeda68b6e42a8b2b697fa3e567225ca05d7c',
)
PRE_REFRESH = Replay(
    'a7330b6f',
    '2c56a1d9eb2015eeb508728d1fd8ae152cc955c6af638884f798edd17b0703cf',
    '5f34b4c6f0df17ece5fc9e2e331d7cf371cfe11bd3fd25dacf7a7363218ae8cc',
)
PRE_RELOAD = Replay(
    '0ffdc971',
    'b61ffa110fb168b98b6e3353650e8cfa7077e04355dc05ece0209ab4874a5690',
    'c4a873e01c75d191bb2c8dac30b736aba0b423316b0f598fbab3970601678290',
)
PRE_ACCOUNTING = Replay(
    'c1ee97d7',
    '56568cb336550a3eb52147b392b0f5692b81394cce3f012a8ce15397661d8826',
    '2cb648a44ab45ad612a6b319edca463d608d7c54c826e7e63fa545f0b7004ee5',
)
PRE_HYBRID = Replay(
    '10f2e50c',
    '3c5af312a43e434e37d0284995e9cdb7bdf809b08d41e0b77b39b553d64134a1',
    '796834a27ba6daa8703aa397a3d3130b01c7e11892faef9fbcf6417ee23b7a0b',
)
PRE_DOH_BODY = Replay(
    '2f95645a',
    '2f3f3f9d0ec965ed8fb720a61351a528a6f63bddefdd52b48538b5f7fb788fcd',
    '3d55de368d3866fdb5cae892423d0c7f439d3d5fa413333a11e0701dcda03e25',
)
PRE_PERSISTENCE = Replay(
    '6e772bdb',
    'ac2b053c81b277990fefaa68eeeb4a12b553906675fdad869b768bc11f3700cf',
    '432c91b78b517ceb007bccf97127e7418d83d6415cfba20e20f508c0113d8b3c',
)
PRE_NATIVE_QUIC = Replay(
    '83de0832',
    '58dfee514ae5371589615fd1ff1d4ba91a02150e0574aef284a4c76d7e8e6765',
    'e350ef981cc68716e830929dde694e2735a017f684a7a235e0c8a53d8da98565',
)
PRE_INDEXED_CACHE = Replay(
    'b142287c',
    'adb2b7ae807ced9bda60db17bb2c1d041b5cb7cf72d608c8ad2bf14bc8ce532b',
    '8685435fd89f4686af854436ffb7ab5f0d72497381a875d2e944cabb0cc69848',
)
CURRENT = Replay(
    'c76eb208',
    'a9b131fce790d8a187afd11147858d41003b680fbb85e4431234b0f5417e4c28',
    '153fee5e171cf901fdb0f84a90b2103ee3018816646fb0c6302f4ad4f359f88d',
)
BASELINE_LOG_SHA = '6f6bd6dcdb8b6c7a871744e1402f37a2e7920752f4e9f8cb98294c2563c81b19'
SOURCES = ('tools/perf/qualify_vm108_cache.py', 'tools/perf/qualify_doq_cache.py',
           'tools/perf/socket_trial.py', 'tools/perf/profile_forwarding_tls.py',
           'tools/reference/replay_resolver_service.py')
ROLES = ('baseline', 'candidate')


def historical(commit, path):
    return subprocess.check_output(['git', 'show', commit + ':' + path], cwd=ROOT)


def validate_environment(sample):
    require(len(sample['loadavg']) == 3 and
            all(type(value) in (float, int) and math.isfinite(value) and value >= 0
                for value in sample['loadavg']) and
            type(sample['available_memory_kib']) is int and sample['available_memory_kib'] > 0,
            'VM108 environment sample differs')


def validate_builds(record, replay):
    # The first experiment used both binaries from the shorter DoQ/cache campaign.
    # Each replay retains that baseline and pins its own stock release.
    previous = json.loads((ROOT / 'evidence/s15/doq-cache-qualification/mixed-ttl.json').read_bytes())
    require(set(record['builds']) == set(ROLES), 'VM108 release build roles differ')
    for role in ROLES:
        build = record['builds'][role]
        current = replay is CURRENT and role == 'candidate'
        validate_runtime_source(build['runtime_source'], ROOT, build['source_commit'], require_current=current)
        if replay is not None and role == 'candidate':
            data = replay.build.read_bytes()
            require(hashlib.sha256(data).hexdigest() == replay.build_sha256, 'VM108 forwarder build digest differs')
            release = json.loads(data)
            stock = release['stock']
            require(release['source_commit'] == build['source_commit'] and
                    same_record(release['runtime_source'], build['runtime_source']) and
                    release['rustc'] == record['rustc'] and stock['profile'] == 'release' and
                    stock['features'] == [] and stock['compiler_messages_sha256'] == build['build_log_sha256'],
                    'VM108 stock release provenance differs')
            expected = stock['binary_sha256']
        else:
            expected = previous[role + '_sha256']
        require(build['binary_sha256'] == expected and
                build['features'] == 'default' and build['incremental'] is False and
                build['inherited_rustflags'] is None and build['inherited_encoded_rustflags'] is None and
                build['command'] == ['cargo', '+1.99.1', 'build', '--release', '--locked', '--offline',
                                     '-p', 'tdnsd'] and re.fullmatch('[a-f0-9]{64}', build['build_log_sha256']),
                'VM108 release build binding differs')

    if replay in (PRE_HYBRID, PRE_DOH_BODY, PRE_PERSISTENCE, PRE_NATIVE_QUIC, PRE_INDEXED_CACHE, CURRENT):
        # The independent rebuild retains the original executable, compiler and recipe.
        # Its fresh Cargo log and schema-three source manifest are pinned separately.
        original = json.loads((FOLDER / 'report.json').read_bytes())
        baseline = original['builds']['baseline']
        manifest = {'schema': 3, 'objects': runtime_objects(ROOT, baseline['source_commit'])}
        rebuilt = {**baseline, 'build_log_sha256': BASELINE_LOG_SHA, 'runtime_source': manifest}
        require(same_record(record['builds']['baseline'], rebuilt) and record['rustc'] == original['rustc'],
                'VM108 rebuilt baseline or compiler differs')


def validate(record, *, require_current=True):
    require(type(require_current) is bool, 'VM108 qualification mode must be boolean')
    validate_run(record, CURRENT if require_current else None)


def validate_run(record, replay):
    commit = record['source_commit']
    validate_builds(record, replay)
    paired = replay in (PRE_EXPIRY, PRE_REFRESH, PRE_RELOAD, PRE_ACCOUNTING, PRE_HYBRID, PRE_DOH_BODY, PRE_PERSISTENCE, PRE_NATIVE_QUIC, PRE_INDEXED_CACHE, CURRENT)
    require(type(record['schema']) is int and record['schema'] == (2 if paired else 1) and
            record['case'] == 'S15-IO-001' and
            record['host_label'] == 'VM108' and record['machine'] == 'x86_64' and
            record['rustc'].startswith('rustc 1.99.1 ') and record['affinity'] == [7] and
            type(record['clock_ticks_per_second']) is int and record['clock_ticks_per_second'] > 0,
            'VM108 qualification identity differs')
    require(set(record['sources_sha256']) == set(SOURCES) and
            all(digest == hashlib.sha256(historical(commit, path)).hexdigest()
                for path, digest in record['sources_sha256'].items()), 'VM108 workload source differs')
    method = record['method']
    expected = dict(cycles=256, cache_entries=16, replies_per_cycle=544,
                    churn_per_cycle=512, churn_batch=8, short_lived_entries=15,
                    short_ttl_secs=1, expiry_wait_secs=1.05, pressure_entries=15,
                    order=['baseline', 'candidate', 'candidate', 'baseline'],
                    service_limits=None, comparison_margin=None,
                    background_load='shared host; sampled every five seconds',
                    qualification='descriptive fixed workload; no release acceptance')
    if paired:
        expected['memory_sampling'] = 'paired VmRSS and VmHWM at boundaries and each cycle'
        require(all(hashlib.sha256((ROOT / path).read_bytes()).hexdigest() == digest
                    for path, digest in record['sources_sha256'].items()), 'VM108 collector changed')
    require(same_record(method, expected), 'VM108 workload, order or qualification limits differ')
    validate_measurements(record, paired=paired)


def validate_memory(run):
    samples = [run.get('memory_before'), *run['cycles'], run.get('memory_after')]
    require(all(type(row) is dict and type(row.get('rss_kib')) is int and
                type(row.get('hwm_kib')) is int and 0 < row['rss_kib'] <= row['hwm_kib']
                for row in samples), 'VM108 paired resource samples differ')
    require(run['peak_kib'] == max(row['hwm_kib'] for row in samples),
            'VM108 peak differs from observed high-water readings')


def validate_measurements(record, *, paired):
    method = record['method']
    require(len(record['runs']) == 4, 'VM108 paired run missing')
    for index, (run, role) in enumerate(zip(record['runs'], method['order'], strict=True)):
        require(type(run['run']) is int and run['run'] == index and run['role'] == role and
                len(run['cycles']) == 256 and run['binary_sha256'] == record['builds'][role]['binary_sha256'] and
                type(run['matched']) is int and run['matched'] == 139264, 'VM108 per-process workload differs')
        require(all(type(run[field]) is int for field in ('elapsed_ns', 'wall_elapsed_ns', 'cpu_ticks', 'peak_kib'))
                and run['elapsed_ns'] >= 256 * 1_050_000_000 and run['wall_elapsed_ns'] >= run['elapsed_ns']
                and run['cpu_ticks'] >= 0 and run['peak_kib'] > 0 and
                len(run['background_samples']) >= run['elapsed_ns'] // 5_000_000_000 - 1,
                'VM108 timing or resource samples missing')
        for sample in [run['environment_before'], run['environment_after'], *run['background_samples']]:
            validate_environment(sample)
        if paired:
            validate_memory(run)
        for cycle in run['cycles']:
            require(all(type(cycle[key]) is int for key in ('replies', 'peer_queries', 'hot_peer_calls')) and
                    cycle['replies'] == 544 and cycle['peer_queries'] == (544 if role == 'baseline' else 543)
                    and cycle['hot_peer_calls'] == (1 if role == 'baseline' else 0),
                    'VM108 correctness or expected peer-work difference changed')
            require(type(cycle['churn_p99_us']) is int and cycle['churn_p99_us'] > 0 and
                    type(cycle['rss_kib']) is int and 0 < cycle['rss_kib'] <= run['peak_kib'],
                    'VM108 per-cycle resource samples differ')


def validate_id_wrap(record, role):
    require(role in ('before', 'after') and type(record['schema']) is int and record['schema'] == 1 and
            type(record['first_ordinal']) is int and record['first_ordinal'] == 65532 and
            type(record['batch_size']) is int and record['batch_size'] == 8,
            'DNS ID-wrap workload differs')
    require(set(record['source_sha256']) ==
            {'tools/perf/check_socket_batch_wrap.py', 'tools/perf/socket_trial.py'} and
            all(digest == hashlib.sha256(historical(record['source_commit'], path)).hexdigest()
                for path, digest in record['source_sha256'].items()), 'DNS ID-wrap source differs')
    if role == 'before':
        require(record.get('error') == "'H' format requires 0 <= number <= 65535" and
                'result' not in record, 'DNS ID-wrap failure was not reproduced')
    else:
        require('error' not in record and same_record(record['result'],
                dict(offered=8, replies=8, unanswered_ids=[], upstream=8)), 'DNS ID-wrap corrected batch failed')


def validate_plan(plan, record):
    require(same_record(plan, {**record, 'runs': []}), 'VM108 premeasurement plan differs')


def validate_replay_control(control, record, role):
    require(control['source_commit'] == record['source_commit'], 'DNS ID-wrap capture source differs')
    require(control['binary_sha256'] == record['builds'][role]['binary_sha256'],
            'DNS ID-wrap control binary differs from timed release')
    validate_id_wrap(control, 'after')


def checked_run(folder, replay=None):
    names = ROLES if replay else ('before', 'after')
    controls = {(name, repeat): folder / f'id-wrap-{name}-{repeat}.json' for name in names for repeat in 'ab'}
    paths = [folder / 'plan.json', folder / 'report.json', *controls.values()]
    if replay:
        paths.append(folder / 'REPLAY-PLAN.md')
    if replay is PRE_EXPIRY:
        paths.extend(folder / name for name in ('initial-plan.md', 'excluded-plan.json', 'excluded-rss.json',
                                              'incomplete.json'))
    if replay is PRE_REFRESH:
        paths.extend((folder / 'initial-plan.md', folder / 'incomplete.json'))
    digest = replay.measurements_sha256 if replay else ARCHIVE_SHA
    verify_group(ROOT, paths, digest, 'VM108 mixed-TTL measurements')
    record = json.loads((folder / 'report.json').read_bytes())
    plan = json.loads((folder / 'plan.json').read_bytes())
    validate_plan(plan, record)
    validate_run(record, replay)
    if not replay:
        stock = json.loads((ROOT / 'evidence/s05/cache-state/explicit_0net.json').read_bytes())['runs'][0]
    for (name, _), path in controls.items():
        control = json.loads(path.read_bytes())
        if replay:
            validate_replay_control(control, record, name)
        else:
            validate_id_wrap(control, name)
            require(control['binary_sha256'] == stock['binary_sha256'],
                    'DNS ID-wrap control binary lacks the stock build binding')
    return record


def verify(folder=FOLDER, *, require_current=True):
    require(type(require_current) is bool, 'VM108 qualification mode must be boolean')
    archive = checked_run(folder)
    previous = checked_run(PRE_LIFETIME.folder, PRE_LIFETIME)
    paired = checked_run(PRE_EXPIRY.folder, PRE_EXPIRY)
    # The first paired collector added simultaneous memory readings to two scripts.
    unchanged = ('tools/perf/socket_trial.py', 'tools/perf/profile_forwarding_tls.py',
                 'tools/reference/replay_resolver_service.py')
    require(all(paired['sources_sha256'][path] == previous['sources_sha256'][path]
                for path in unchanged), 'VM108 DNS workload changed between paired replays')
    prior = checked_run(PRE_REFRESH.folder, PRE_REFRESH)
    require(same_record(prior['sources_sha256'], paired['sources_sha256']),
            'VM108 previous workload differs from paired memory sampling')
    pre_reload = checked_run(PRE_RELOAD.folder, PRE_RELOAD)
    require(same_record(pre_reload['sources_sha256'], paired['sources_sha256']),
            'VM108 pre-reload workload differs from paired memory sampling')
    pre_accounting = checked_run(PRE_ACCOUNTING.folder, PRE_ACCOUNTING)
    require(same_record(pre_accounting['sources_sha256'], paired['sources_sha256']),
            'VM108 pre-accounting workload differs from paired memory sampling')
    pre_hybrid = checked_run(PRE_HYBRID.folder, PRE_HYBRID)
    require(same_record(pre_hybrid['sources_sha256'], paired['sources_sha256']),
            'VM108 pre-hybrid workload differs from paired sampling')
    pre_body = checked_run(PRE_DOH_BODY.folder, PRE_DOH_BODY)
    require(same_record(pre_body['sources_sha256'], paired['sources_sha256']),
            'VM108 pre-body workload differs from paired sampling')
    pre_persistence = checked_run(PRE_PERSISTENCE.folder, PRE_PERSISTENCE)
    require(same_record(pre_persistence['sources_sha256'], paired['sources_sha256']),
            'VM108 pre-persistence workload differs from paired sampling')
    pre_native_quic = checked_run(PRE_NATIVE_QUIC.folder, PRE_NATIVE_QUIC)
    require(same_record(pre_native_quic['sources_sha256'], paired['sources_sha256']),
            'VM108 pre-native-QUIC workload differs from paired sampling')
    pre_indexed_cache = checked_run(PRE_INDEXED_CACHE.folder, PRE_INDEXED_CACHE)
    require(same_record(pre_indexed_cache['sources_sha256'], paired['sources_sha256']),
            'VM108 pre-indexed-cache workload differs from paired sampling')
    record = archive
    if require_current:
        record = checked_run(CURRENT.folder, CURRENT)
        require(same_record(record['sources_sha256'], paired['sources_sha256']),
                'VM108 workload changed since paired memory sampling')
    for replay in (previous, paired, prior, pre_reload, pre_accounting):
        require(same_record(replay['builds']['baseline'], archive['builds']['baseline']) and
                replay['rustc'] == archive['rustc'], 'VM108 retained baseline or compiler differs')
    return sum(run['matched'] for run in record['runs'])


if __name__ == '__main__':
    print(verify(), 'VM108 mixed-TTL replies verified; service-limit decisions remain open.')
