"""S03-UDP-BATCH-002. Run the fixed loopback workload against five adapter modes."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import subprocess
import sys

from evaluate_udp_batch import ROOT, controls, require, trial

CASE = 'S03-UDP-BATCH-002'
MODES = [['recvmsg', 'copy'], ['recvmmsg', 'reuse'], ['recvmmsg', 'in-place'],
         ['recvmmsg', 'single'], ['recvmmsg', 'grouped']]
# Each block contains a baseline followed by four candidates and the reverse.
# Rotate candidates between blocks to vary distance to the baseline.
ORDER = []
for block in range(6):
    forward = [0] + [1 + (block+i) % 4 for i in range(4)]
    ORDER.extend(forward + forward[::-1])

RULE = dict(paired_median_saturation_min=1.05, paired_median_low_p99_max=1.05,
            paired_median_cpu_max=1.05, worst_paired_loss_increase_max=0)
FILES = ['tools/transport/verify_udp_batch.py', 'tools/transport/evaluate_udp_batch.py', 'tools/transport/evaluate_udp_replies.py',
         'crates/tdns-transport/src/udp_destination.rs', 'tools/transport/verify_udp_replies.py',
         *['tools/transport/udp-reply-trial/'+name for name in
           ('Cargo.toml', 'Cargo.lock', 'src/main.rs', 'src/reply.rs')]]
TARGET = ROOT/'.reference/udp-reply-target'
BINARY = TARGET/'release/udp-reply-trial'
BUILD = ['cargo', '+1.99.1', 'build', '--release', '--locked', '--offline',
         '--manifest-path', 'tools/transport/udp-reply-trial/Cargo.toml']
FLAGS = dict(CARGO_INCREMENTAL='0', CARGO_PROFILE_RELEASE_DEBUG='0')


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def sources():
    return {path: digest(ROOT/path) for path in FILES}


def command(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True).strip()


def collect(output, parent):
    namespace = os.readlink('/proc/self/ns/net')
    require(namespace != parent and [l.split(':')[0].strip() for l in
            Path('/proc/net/dev').read_text().splitlines()[2:]] == ['lo'], 'private loopback required')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    controls()
    require(len(os.sched_getaffinity(0)) == 2, 'pin two CPUs for driver and adapter')
    require(not command('git', 'status', '--porcelain', '--untracked-files=all'), 'clean build checkout required')
    require(not any(os.environ.get(k) for k in ('RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS', 'RUSTC_WRAPPER')),
            'unexpected compiler flags or wrapper')
    inputs = sources()
    subprocess.run(BUILD, cwd=ROOT, env=dict(os.environ, **FLAGS, CARGO_TARGET_DIR=str(TARGET)), check=True)
    report = dict(case=CASE, schema=1, scope='IPv4 loopback adapter only', rule=RULE, order=ORDER,
                  commit=command('git', 'rev-parse', 'HEAD'), source_sha256=inputs,
                  compiler=command('rustc', '+1.99.1', '-Vv'), build=BUILD, flags=FLAGS,
                  binary_sha256=digest(BINARY), environment=dict(
                      kernel=platform.release(), machine=platform.machine(), python=platform.python_version(),
                      affinity=sorted(os.sched_getaffinity(0)), load=list(os.getloadavg()),
                      namespace=namespace, parent_namespace=parent,
                      limitations='Shared host. Clock, power and other host workload uncontrolled.'),
                  complete=False, samples=[])
    with output.open('x') as stream:
        for sequence, index in enumerate(ORDER):
            try:
                row = trial(BINARY, MODES[index])
                report['samples'].append(dict(sequence=sequence, **row))
                if sequence == len(ORDER)-1:
                    require(sources() == inputs and digest(BINARY) == report['binary_sha256'] and
                            command('git', 'rev-parse', 'HEAD') == report['commit'], 'inputs changed during trial')
                    report['complete'] = True
                print(sequence, MODES[index], flush=True)
            except Exception as error:
                report['failure'] = dict(sequence=sequence, error=str(error))
                raise
            finally:
                stream.seek(0)
                json.dump(report, stream, indent=2)
                stream.write('\n')
                stream.truncate()
                stream.flush()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('--parent-namespace')
    args = parser.parse_args()
    if args.parent_namespace:
        collect(args.output, args.parent_namespace)
    else:
        subprocess.run(['unshare', '--user', '--map-root-user', '--net', '--', sys.executable,
                        str(Path(__file__).resolve()), str(args.output.resolve()), '--parent-namespace',
                        os.readlink('/proc/self/ns/net')], check=True)
