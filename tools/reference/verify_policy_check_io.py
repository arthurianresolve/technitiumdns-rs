"""Measure network calls of the S04-EXPLAIN-001/002 CLI cases on Linux.

Run after building the tdnsd blocking integration test. Raw syscall logs live
only for the duration of this check. No external service or root is needed.
"""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def measure(tracer, test):
    daemon = test.parent.parent / 'tdnsd'
    identities = [digest(test), digest(daemon)]
    with tempfile.TemporaryDirectory(prefix='tdns-check-') as tmp:
        result = subprocess.run(
            [tracer, '-ff', '-qq', '-s', '4096', '-o', str(Path(tmp) / 'calls'),
             '-e', 'trace=%network,execve,exit_group,clone,clone3,fork,vfork',
             test, 'check::', '--test-threads=1'],
            check=True, capture_output=True, text=True, timeout=90)
        if '7 passed; 0 failed' not in result.stdout or result.stderr:
            raise ValueError('incomplete CLI integration tests or tracer errors')
        records = [p.read_text().splitlines() for p in Path(tmp).glob('calls.*')]
    if identities != [digest(test), digest(daemon)]:
        raise ValueError('executables changed during observation')
    return validate(records, daemon) | dict(test_sha256=identities[0], daemon_sha256=identities[1])


def validate(records, daemon):
    exits = Counter()
    control = False
    for lines in records:
        if not any(line.startswith(f'execve("{daemon}",') for line in lines):
            # The tied-source test binds the loopback HTTP observer in its parent.
            control |= any(line.startswith('bind(') and 'AF_INET' in line and '127.0.0.1' in line
                           and line.endswith('= 0') for line in lines)
            continue
        if not (len(lines) == 3 and lines[0].startswith(f'execve("{daemon}",')
                and '"policy", "check"' in lines[0] and lines[0].endswith('= 0')
                and lines[1].startswith('socketpair(AF_UNIX,') and lines[1].endswith('= 0')):
            raise ValueError('unexpected network or process call, or incomplete CLI observation')
        exit_code = re.fullmatch(r'exit_group\(([012])\)\s+= \?', lines[-1])
        if not exit_code:
            raise ValueError('incomplete CLI exit')
        exits[exit_code[1]] += 1
    if not control or exits != {'0': 77, '1': 8, '2': 21}:
        raise ValueError('missing loopback control or wrong CLI process counts')
    return dict(processes=exits.total(), exit_statuses=dict(exits), loopback_control=control,
                unix_socket_pairs=exits.total(), internet_sockets=0, upstream_sends=0)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('test', type=Path, help='path to the locked blocking integration test executable')
    parser.add_argument('--strace', default='strace')
    args = parser.parse_args()
    print(json.dumps(measure(args.strace, args.test.resolve(strict=True)), sort_keys=True))
