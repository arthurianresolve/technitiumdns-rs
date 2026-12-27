"""Verify the frozen VM108 pressure schedule, build identities and ID-wrap controls."""

import hashlib
import json
import math
from pathlib import Path
import re
import subprocess

from compare_policy_lists import require
from compare_resolver_validation import same_record
from reviewed_evidence import verify_group
from runtime_qualification import qualify_runtime_source as validate_runtime_source


ROOT = Path(__file__).resolve().parents[2]
FOLDER = ROOT / 'evidence/s15/vm108-cache-qualification'
REPLAY = ROOT / 'evidence/s15/vm108-cache-608c18b5'
ARCHIVE_SHA = 'd7e61e35d0a0bb526788ff98924175f03a0c517850e1ee322558653384bd2aa2'
REPLAY_SHA = '856a273d929b1a8ecdc020f09e6e07756e417dd63ebf485ca4d6c268758a2106'
BUILD = ROOT / 'evidence/s05/integrated-forwarder-608c18b5/build.json'
BUILD_SHA = 'd9c9aae580aac65e3a3f2aeac234c30a70e056ebcc9895e3415f0c8295c324da'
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


def validate_builds(record, require_current):
    # The first experiment used both binaries from the shorter DoQ/cache campaign.
    # This replay retains its baseline and uses the separately qualified stock release.
    previous = json.loads((ROOT / 'evidence/s15/doq-cache-qualification/mixed-ttl.json').read_bytes())
    require(set(record['builds']) == set(ROLES), 'VM108 release build roles differ')
    for role in ROLES:
        build = record['builds'][role]
        current = require_current and role == 'candidate'
        validate_runtime_source(build['runtime_source'], ROOT, build['source_commit'], require_current=current)
        if current:
            data = BUILD.read_bytes()
            require(hashlib.sha256(data).hexdigest() == BUILD_SHA, 'VM108 forwarder build digest differs')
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


def validate(record, *, require_current=True):
    require(type(require_current) is bool, 'VM108 qualification mode must be boolean')
    commit = record['source_commit']
    require(type(record['schema']) is int and record['schema'] == 1 and record['case'] == 'S15-IO-001' and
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
    require(same_record(method, expected), 'VM108 workload, order or qualification limits differ')
    validate_builds(record, require_current)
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


def checked_run(folder, *, current):
    names = ROLES if current else ('before', 'after')
    controls = {(name, repeat): folder / f'id-wrap-{name}-{repeat}.json' for name in names for repeat in 'ab'}
    paths = [folder / 'plan.json', folder / 'report.json', *controls.values()]
    if current:
        paths.append(folder / 'REPLAY-PLAN.md')
    verify_group(ROOT, paths, REPLAY_SHA if current else ARCHIVE_SHA, 'VM108 mixed-TTL measurements')
    record = json.loads((folder / 'report.json').read_bytes())
    plan = json.loads((folder / 'plan.json').read_bytes())
    validate_plan(plan, record)
    validate(record, require_current=current)
    if not current:
        stock = json.loads((ROOT / 'evidence/s05/cache-state/explicit_0net.json').read_bytes())['runs'][0]
    for (name, _), path in controls.items():
        control = json.loads(path.read_bytes())
        if current:
            validate_replay_control(control, record, name)
        else:
            validate_id_wrap(control, name)
            require(control['binary_sha256'] == stock['binary_sha256'],
                    'DNS ID-wrap control binary lacks the stock build binding')
    return record


def verify(folder=FOLDER, *, require_current=True):
    require(type(require_current) is bool, 'VM108 qualification mode must be boolean')
    archive = checked_run(folder, current=False)
    record = archive
    if require_current:
        record = checked_run(REPLAY, current=True)
        require(same_record(record['builds']['baseline'], archive['builds']['baseline']) and
                record['rustc'] == archive['rustc'], 'VM108 retained baseline or compiler differs')
    return sum(run['matched'] for run in record['runs'])


if __name__ == '__main__':
    print(verify(), 'VM108 mixed-TTL replies verified; service-limit decisions remain open.')
