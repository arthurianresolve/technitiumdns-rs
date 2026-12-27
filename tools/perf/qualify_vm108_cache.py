"""Run the declared mixed-TTL cache workload on VM108 in alternating order."""

import argparse
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'reference'))

from compare_policy_lists import require
from profile_forwarding_tls import sha256
from qualify_doq_cache import cache_trial
from replay_native_stale_referral import require_isolated_namespace
from runtime_source import capture_runtime_source


ROOT = Path(__file__).resolve().parents[2]
SOURCES = ('tools/perf/qualify_vm108_cache.py', 'tools/perf/qualify_doq_cache.py',
           'tools/perf/socket_trial.py', 'tools/perf/profile_forwarding_tls.py',
           'tools/reference/replay_resolver_service.py')


def build_identity(binary, source, log):
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=source, text=True).strip()
    return dict(source_commit=commit, runtime_source=capture_runtime_source(source, commit),
                binary_sha256=sha256(binary), build_log_sha256=sha256(log),
                command=['cargo', '+1.99.1', 'build', '--release', '--locked', '--offline', '-p', 'tdnsd'],
                features='default', incremental=False,
                inherited_rustflags=os.environ.get('RUSTFLAGS'),
                inherited_encoded_rustflags=os.environ.get('CARGO_ENCODED_RUSTFLAGS'))


def environment():
    available = next(int(line.split()[1]) for line in Path('/proc/meminfo').read_text().splitlines()
                     if line.startswith('MemAvailable:'))
    return dict(loadavg=list(os.getloadavg()), available_memory_kib=available)


def capture(args):
    require_isolated_namespace()
    require(args.cpu in os.sched_getaffinity(0) and 128 <= args.cycles <= 65536,
            'select an available CPU and at least 128 pressure cycles')
    os.sched_setaffinity(0, {args.cpu})
    args.output.mkdir(parents=True, exist_ok=True)
    require(not (args.output / 'report.json').exists(), 'use a fresh qualification directory')
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    identities = {role: build_identity(getattr(args, role), getattr(args, role + '_source'),
                                       getattr(args, role + '_build_log'))
                  for role in ('baseline', 'candidate')}
    record = dict(schema=2, case='S15-IO-001', host_label='VM108', source_commit=commit,
                  sources_sha256={path: sha256(ROOT / path) for path in SOURCES}, builds=identities,
                  rustc=subprocess.check_output(['rustc', '+1.99.1', '-vV'], text=True).strip(),
                  kernel=platform.release(), machine=platform.machine(), libc=list(platform.libc_ver()),
                  affinity=sorted(os.sched_getaffinity(0)), clock_ticks_per_second=os.sysconf('SC_CLK_TCK'),
                  method=dict(cycles=args.cycles, cache_entries=16, replies_per_cycle=544,
                              churn_per_cycle=512, churn_batch=8, short_lived_entries=15,
                              short_ttl_secs=1, expiry_wait_secs=1.05, pressure_entries=15,
                              order=['baseline', 'candidate', 'candidate', 'baseline'],
                              memory_sampling='paired VmRSS and VmHWM at boundaries and each cycle',
                              service_limits=None, comparison_margin=None,
                              background_load='shared host; sampled every five seconds',
                              qualification='descriptive fixed workload; no release acceptance'), runs=[])
    (args.output / 'plan.json').write_text(json.dumps(record, indent=2) + '\n')
    with tempfile.TemporaryDirectory() as work:
        for index, role in enumerate(record['method']['order']):
            binary = getattr(args, role)
            require(sha256(binary) == identities[role]['binary_sha256'], 'qualification binary changed')
            before, samples, stop = environment(), [], threading.Event()
            def sample():
                while not stop.wait(5):
                    samples.append(environment())
            monitor = threading.Thread(target=sample, daemon=True)
            monitor.start()
            started = time.monotonic_ns()
            try:
                result = cache_trial(binary, Path(work), args.cycles)
            finally:
                stop.set()
                monitor.join(timeout=6)
            require(all(row['hot_peer_calls'] == (1 if role == 'baseline' else 0)
                        for row in result['cycles']), 'mixed-TTL correctness or expected peer-work difference changed')
            require(sha256(binary) == identities[role]['binary_sha256'], 'qualification binary changed during run')
            result.update(role=role, run=index, wall_elapsed_ns=time.monotonic_ns() - started,
                          environment_before=before, environment_after=environment(), background_samples=samples)
            (args.output / ('run-' + str(index) + '.json')).write_text(json.dumps(result, indent=2) + '\n')
            record['runs'].append(result)
            print(role, index, result['matched'], 'verified replies', flush=True)
    require(all(sha256(ROOT / path) == digest for path, digest in record['sources_sha256'].items()),
            'qualification workload changed during execution')
    (args.output / 'report.json').write_text(json.dumps(record, indent=2) + '\n')
    print(args.output / 'report.json', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for role in ('baseline', 'candidate'):
        parser.add_argument('--' + role, type=Path, required=True)
        parser.add_argument('--' + role + '-source', type=Path, required=True)
        parser.add_argument('--' + role + '-build-log', type=Path, required=True)
    parser.add_argument('--cycles', type=int, default=256)
    parser.add_argument('--cpu', type=int, default=7)
    parser.add_argument('--output', type=Path, required=True)
    capture(parser.parse_args())
