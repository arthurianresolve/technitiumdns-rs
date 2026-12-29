#!/usr/bin/env python3
"""Compare the Q047 incomplete HTTP body and recovery with the original API service."""

import argparse
import copy
from email.utils import formatdate
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time

import compare_feed_edits as api
from compare_policy_lists import require
from compare_resolver_validation import same_record
import replay_interrupted_feed as rust
from replay_resolver_service import quiet


REPORT = api.REPORT.with_name('original-interrupted.json')
GOOD = api.body('current')
PARTIAL = api.body('obsolete')
STOPS = ('StopAsync', 'SIGKILL', 'SIGKILL', 'StopAsync')


def observe(command, folder, stop):
    """Persist A before interrupting a manual refresh. Keep that URL through restart."""
    folder.mkdir()
    password = secrets.token_hex(24)
    steps, processes = [], []
    with socket.socket() as server:
        server.settimeout(8)
        server.bind(('127.0.0.1', 0))
        server.listen()
        port = server.getsockname()[1]
        cache = folder / 'blocklists' / api.sha(f'http://127.0.0.1:{port}/a'.encode())
        staged = cache.with_suffix('.downloading')

        def snapshot():
            require(set(cache.parent.iterdir()) <= {cache, staged}, 'unexpected feed file')
            return {'digest': api.sha(cache.read_bytes()), 'mtime': formatdate(cache.stat().st_mtime, usegmt=True),
                    'staged': staged.exists()}

        def record(action):
            print(action, file=process.stdin, flush=True)
            row = api.read(process)
            require(row['command'] == action, 'reference command order changed')
            steps.append(row)

        def pending():
            record('refresh')
            conn, validators = api.request(server, 'a')
            steps[-1]['validators'] = validators
            return conn

        with api.original(command, folder, port, password) as (process, meta):
            processes.append(meta)
            record('a')
            with pending() as conn:
                api.send_body(conn, GOOD, rust.OLD)
            record('finish')
            initial = snapshot()
        with subprocess.Popen([*command, folder, str(port)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              text=True) as process:
            try:
                print(password, file=process.stdin, flush=True)
                meta = api.read(process)
                require(meta['pid'] == process.pid, 'wrong interrupted process')
                processes.append(meta)
                record('current')
                with pending() as held:
                    api.send_body(held, PARTIAL, rust.NEW, remaining=1)
                    deadline = time.monotonic() + 4
                    while not staged.exists():
                        require(time.monotonic() < deadline, 'original did not stage the incomplete body')
                        time.sleep(0.01)
                    record('current')
                    during = snapshot()
                    quiet(held)
                    if stop == 'StopAsync':
                        # EOF exits the probe's command loop and awaits DnsWebService.StopAsync.
                        process.stdin.close()
                    else:
                        process.kill()
                    status = process.wait(timeout=8)
                    after = snapshot()
            finally:
                if process.poll() is None:
                    process.kill()

        with api.original(command, folder, port, password) as (process, meta):
            processes.append(meta)
            record('current')
            restart = snapshot()
            with pending() as conn:
                conn.sendall(b'HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n')
            record('finish')
            unchanged = snapshot()
            with pending() as conn:
                api.send_body(conn, api.body('replacement'), rust.NEW)
            record('finish')
            replaced = snapshot()
            quiet(server)
    return dict(stop=stop, status=status, processes=processes, steps=steps,
                files=dict(initial=initial, during=during, after_exit=after, restart=restart,
                           after_304=unchanged, after_200=replaced))


def capture(reference, outer, pinned):
    require(os.readlink('/proc/self/ns/net') != outer and socket.if_nameindex() == [(1, 'lo')],
            'use a disposable network namespace')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    with tempfile.TemporaryDirectory(dir=api.ROOT / '.reference') as temporary:
        work = Path(temporary)
        dotnet, binary, sdk = api.build(reference, work)
        require(sdk == pinned['sdk'] and api.sha(binary.read_bytes()) == pinned['probe_sha256'],
                'rebuild differs from the original management probe')
        command = [dotnet, binary, outer, api.MANIFEST, api.COMMON]
        return dict(schema=1, case='S04-LISTS-001', collector_sha256=api.sha(Path(__file__).read_bytes()),
                    probe_sha256=pinned['probe_sha256'],
                    runs=[observe(command, work / str(i), stop) for i, stop in enumerate(STOPS)])


def verify(result, pinned):
    require(result['schema'] == 1 and result['case'] == 'S04-LISTS-001'
            and result['collector_sha256'] == api.sha(Path(__file__).read_bytes())
            and result['probe_sha256'] == pinned['probe_sha256'], 'interruption probe identity changed')
    expected_process = pinned['runs'][0]['processes'][0].copy()
    del expected_process['pid']
    first = dict(digest=api.sha(GOOD), mtime=rust.OLD, staged=False)
    held = first | {'staged': True}
    new = dict(digest=api.sha(api.body('replacement')), mtime=rust.NEW, staged=False)
    expected_files = dict(initial=first, during=held, after_exit=held, restart=held, after_304=held, after_200=new)
    commands = ('a', 'refresh', 'finish', 'current', 'refresh', 'current',
                'current', 'refresh', 'finish', 'refresh', 'finish')
    pids = set()
    for run, stop in zip(result['runs'], STOPS, strict=True):
        require(run['stop'] == stop and same_record(run['status'], -9 if stop == 'SIGKILL' else 0),
                'original termination changed')
        require(len(run['processes']) == 3, 'missing original process')
        for meta in run['processes']:
            pid = meta['pid']
            require(type(pid) is int and pid > 0 and pid not in pids and meta == expected_process | {'pid': pid},
                    'original process or assembly changed')
            pids.add(pid)
        require(same_record(run['files'], expected_files), 'saved file or staging state changed')
        for i, (row, command) in enumerate(zip(run['steps'], commands, strict=True)):
            blocked = [] if i < 2 else ['replacement' if i == 10 else 'current']
            expected = dict(command=command, source='a', blocked=blocked)
            if command == 'refresh':
                expected['validators'] = [] if i == 1 else [rust.OLD]
            require(same_record(row, expected), f'original step {i} changed')
    return {'schedules': len(STOPS), 'processes': len(pids), 'readbacks': len(STOPS) * len(commands),
            'staged_after_304': len(STOPS)}


def verify_controls(result, pinned):
    altered = copy.deepcopy(result)
    run = altered['runs'][0]
    for row, key, wrong, reason in (
        (run, 'status', -9, 'original termination changed'),
        (run['processes'][1], 'pid', run['processes'][0]['pid'], 'original process or assembly changed'),
        (run['files']['after_exit'], 'digest', api.sha(PARTIAL), 'saved file or staging state changed'),
        (run['files']['after_304'], 'staged', False, 'saved file or staging state changed'),
        (run['steps'][5], 'blocked', ['obsolete'], 'original step 5 changed'),
        (run['steps'][7], 'validators', [rust.NEW], 'original step 7 changed'),
    ):
        saved = row[key]
        row[key] = wrong
        try:
            verify(altered, pinned)
        except ValueError as error:
            require(str(error) == reason, f'control failed for the wrong reason: {error}')
        else:
            raise ValueError(f'accepted incorrect original observation: {reason}')
        row[key] = saved


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--capture', type=Path)
    parser.add_argument('--report', type=Path, default=REPORT)
    parser.add_argument('--outer-netns', help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.capture and args.outer_netns is None:
        os.execvp('unshare', ['unshare', '-Urn', sys.executable, '-B', __file__, *sys.argv[1:],
                             '--outer-netns', os.readlink('/proc/self/ns/net')])
    pinned = json.loads(api.REPORT.read_bytes())
    api.verify(pinned)
    rust.verify(json.loads(rust.REPORT.read_bytes()))
    if args.capture:
        (api.ROOT / '.reference').mkdir(exist_ok=True)
        result = capture(args.capture.resolve(strict=True), args.outer_netns, pinned)
    else:
        result = json.loads(args.report.read_bytes())
    summary = verify(result, pinned)
    verify_controls(result, pinned)
    if args.capture:
        with args.report.open('x') as output:
            json.dump(result, output, indent=2)
            output.write('\n')
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
