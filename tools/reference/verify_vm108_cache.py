"""Verify the fixed VM108 workload, build identities and ID-wrap controls."""

import hashlib
import json
from pathlib import Path
import re
import subprocess

from compare_policy_lists import require
from runtime_qualification import qualify_runtime_source as validate_runtime_source


ROOT = Path(__file__).resolve().parents[2]
FOLDER = ROOT / 'evidence/s15/vm108-cache-qualification'
SOURCES = ('tools/perf/qualify_vm108_cache.py', 'tools/perf/qualify_doq_cache.py',
           'tools/perf/socket_trial.py', 'tools/perf/profile_forwarding_tls.py',
           'tools/reference/replay_resolver_service.py')


def historical(commit, path):
    return subprocess.check_output(['git', 'show', commit + ':' + path], cwd=ROOT)


def validate_environment(sample):
    require(len(sample['loadavg']) == 3 and all(value >= 0 for value in sample['loadavg']) and
            sample['available_memory_kib'] > 0, 'VM108 environment sample differs')


def validate(record, *, require_current=True):
    commit = record['source_commit']
    require(record['schema'] == 1 and record['case'] == 'S15-IO-001' and
            record['host_label'] == 'VM108' and record['machine'] == 'x86_64' and
            record['rustc'].startswith('rustc 1.99.1 ') and record['affinity'] == [7],
            'VM108 qualification identity differs')
    require(set(record['sources_sha256']) == set(SOURCES) and
            all(digest == hashlib.sha256(historical(commit, path)).hexdigest()
                for path, digest in record['sources_sha256'].items()), 'VM108 workload source differs')
    method = record['method']
    require(method == dict(cycles=256, cache_entries=16, replies_per_cycle=544,
                          churn_per_cycle=512, churn_batch=8, short_lived_entries=15,
                          short_ttl_secs=1, expiry_wait_secs=1.05, pressure_entries=15,
                          order=['baseline', 'candidate', 'candidate', 'baseline'],
                          service_limits=None, comparison_margin=None,
                          background_load='shared host; sampled every five seconds',
                          qualification='descriptive fixed workload; no release acceptance'),
            'VM108 workload, order or qualification limits differ')
    trusted = json.loads((ROOT / 'evidence/s15/doq-cache-qualification/mixed-ttl.json').read_bytes())
    for role in ('baseline', 'candidate'):
        build = record['builds'][role]
        validate_runtime_source(build['runtime_source'], ROOT, build['source_commit'],
                                require_current=require_current and role == 'candidate')
        require(build['binary_sha256'] == trusted[role + '_sha256'] and
                build['features'] == 'default' and build['incremental'] is False and
                build['inherited_rustflags'] is None and build['inherited_encoded_rustflags'] is None and
                build['command'] == ['cargo', '+1.99.1', 'build', '--release', '--locked', '--offline',
                                     '-p', 'tdnsd'] and re.fullmatch('[a-f0-9]{64}', build['build_log_sha256']),
                'VM108 release build binding differs')
    require(len(record['runs']) == 4, 'VM108 paired run missing')
    for index, (run, role) in enumerate(zip(record['runs'], method['order'], strict=True)):
        require(run['run'] == index and run['role'] == role and len(run['cycles']) == 256 and
                run['binary_sha256'] == record['builds'][role]['binary_sha256'] and
                run['matched'] == 139264, 'VM108 per-process workload differs')
        require(run['elapsed_ns'] >= 256 * 1_050_000_000 and
                run['wall_elapsed_ns'] >= run['elapsed_ns'] and run['cpu_ticks'] >= 0 and
                run['peak_kib'] > 0 and len(run['background_samples']) >=
                int(run['elapsed_ns'] // 5_000_000_000) - 1, 'VM108 timing or resource samples missing')
        for sample in [run['environment_before'], run['environment_after'], *run['background_samples']]:
            validate_environment(sample)
        for cycle in run['cycles']:
            require(cycle['replies'] == 544 and cycle['peer_queries'] == (544 if role == 'baseline' else 543)
                    and cycle['hot_peer_calls'] == (1 if role == 'baseline' else 0),
                    'VM108 correctness or expected peer-work difference changed')
            require(cycle['churn_p99_us'] > 0 and 0 < cycle['rss_kib'] <= run['peak_kib'],
                    'VM108 per-cycle resource samples differ')


def validate_id_wrap(record, role):
    require(record['schema'] == 1 and record['first_ordinal'] == 65532 and record['batch_size'] == 8,
            'DNS ID-wrap workload differs')
    require(set(record['source_sha256']) ==
            {'tools/perf/check_socket_batch_wrap.py', 'tools/perf/socket_trial.py'} and
            all(digest == hashlib.sha256(historical(record['source_commit'], path)).hexdigest()
                for path, digest in record['source_sha256'].items()), 'DNS ID-wrap source differs')
    if role == 'before':
        require(record.get('error') == "'H' format requires 0 <= number <= 65535" and
                'result' not in record, 'DNS ID-wrap failure was not reproduced')
    else:
        require('error' not in record and record['result'] ==
                dict(offered=8, replies=8, unanswered_ids=[], upstream=8), 'DNS ID-wrap corrected batch failed')


def verify(folder=FOLDER, *, require_current=True):
    record = json.loads((folder / 'report.json').read_bytes())
    plan = json.loads((folder / 'plan.json').read_bytes())
    require(plan['runs'] == [] and {key: value for key, value in record.items() if key != 'runs'} ==
            {key: value for key, value in plan.items() if key != 'runs'}, 'VM108 premeasurement plan differs')
    validate(record, require_current=require_current)
    binary = None
    for role in ('before', 'after'):
        for repeat in ('a', 'b'):
            control = json.loads((folder / ('id-wrap-' + role + '-' + repeat + '.json')).read_bytes())
            validate_id_wrap(control, role)
            require(binary is None or binary == control['binary_sha256'], 'DNS ID-wrap daemon changed')
            binary = control['binary_sha256']
    stock = json.loads((ROOT / 'evidence/s05/cache-state/explicit_0net.json').read_bytes())['runs'][0]
    require(binary == stock['binary_sha256'], 'DNS ID-wrap control binary lacks the stock build binding')
    return sum(run['matched'] for run in record['runs'])


if __name__ == '__main__':
    print(verify(), 'VM108 mixed-TTL replies verified; service-limit decisions remain open.')
