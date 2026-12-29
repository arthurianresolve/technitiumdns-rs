#!/usr/bin/env python3
"""Q047 / S04-LISTS-001. Hold an original API refresh across URL changes and recovery."""

import argparse
from contextlib import contextmanager
import copy
from email.utils import formatdate
import json
import os
from pathlib import Path
import secrets
import select
import socket
import subprocess
import sys
import tempfile

from compare_policy_lists import require
from compare_resolver_validation import same_record
from replay_interrupted_feed import request, send_body, sha
from replay_resolver_service import quiet


ROOT = Path(__file__).resolve().parents[2]
REPORT = ROOT / 'evidence/s04/feed-status/original-url-edits.json'
MANIFEST = ROOT / 'evidence/s00/review-2026-12-15/reproduction.json'
COMMON = ROOT / 'evidence/s04/core-wire-reference.json'
PROBE = Path(__file__).with_name('FeedEdits')
OLD = 'Mon, 14 Dec 2026 10:00:00 GMT'
NEW = 'Mon, 14 Dec 2026 11:00:00 GMT'
SOURCES = (Path(__file__), PROBE / 'Program.cs', PROBE / 'FeedEdits.csproj',
           Path(__file__).with_name('replay_interrupted_feed.py'), MANIFEST, COMMON)


def sources():
    return {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in SOURCES}


def body(marker):
    return f'{marker}.lab.example.com\n'.encode()


def read(process):
    require(select.select([process.stdout], [], [], 15)[0], 'reference management call timed out')
    line = process.stdout.readline()
    require(line, 'reference stopped during management call')
    return json.loads(line)


@contextmanager
def original(command, folder, port, password):
    with subprocess.Popen([*command, folder, str(port)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          text=True) as process:
        try:
            print(password, file=process.stdin, flush=True)
            meta = read(process)
            require(meta['pid'] == process.pid, 'wrong reference process')
            yield process, meta
            process.stdin.close()
            require(process.wait(timeout=12) == 0 and not process.stdout.read(), 'reference shutdown failed')
        finally:
            if process.poll() is None:
                process.kill()


def observe(command, folder, mode):
    """Match the two URL schedules in tdns-engine/tests/feed_refresh.rs."""
    folder.mkdir()
    password = secrets.token_hex(24)
    steps, processes = [], []
    with socket.socket() as server:
        server.settimeout(8)
        server.bind(('127.0.0.1', 0))
        server.listen()
        port = server.getsockname()[1]
        paths = {sha(f'http://127.0.0.1:{port}/{source}'.encode()): source for source in 'ab'}

        def record(action):
            print(action, file=process.stdin, flush=True)
            step = read(process)
            require(step['command'] == action, 'reference command order changed')
            step['cache'] = {
                paths[file.name]: [sha(file.read_bytes()), formatdate(file.stat().st_mtime, usegmt=True)]
                for file in (folder / 'blocklists').iterdir()
            }
            steps.append(step)

        def pending(source):
            record('refresh')
            conn, validators = request(server, source)
            steps[-1]['validators'] = validators
            return conn

        with original(command, folder, port, password) as (process, meta):
            processes.append(meta)
            record('a')
            if mode == 'ab':
                with pending('a') as first:
                    send_body(first, body('old'), OLD)
                record('finish')
            with pending('a') as held:
                record('b')
                if mode == 'aba':
                    record('a')
                quiet(server)
                quiet(held)
                send_body(held, body('obsolete'), OLD if mode == 'aba' else NEW)
            record('finish')
            marker = 'current' if mode == 'aba' else 'replacement'
            with pending(mode[-1]) as fresh:
                send_body(fresh, body(marker), NEW)
            record('finish')
            quiet(server)

        with original(command, folder, port, password) as (process, meta):
            processes.append(meta)
            record(marker)
            with pending(mode[-1]) as check:
                check.sendall(b'HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n')
            record('finish')
            quiet(server)
    return {'mode': mode, 'processes': processes, 'steps': steps}


def build(reference, work):
    manifest = json.loads(MANIFEST.read_bytes())
    for name in ('DnsServer', 'TechnitiumLibrary'):
        revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=reference / name, text=True)
        require(revision.strip() == manifest['source'][name]['commit'], f'wrong reference source for {name}')
    dotnet = reference / 'dotnet/dotnet'
    release = reference / 'DnsServer/DnsServerCore/bin/Release'
    os.environ.update(DOTNET_ROOT=str(dotnet.parent), DOTNET_CLI_HOME=str(work / 'cli'),
                      DOTNET_CLI_TELEMETRY_OPTOUT='1', DOTNET_NOLOGO='1',
                      DOTNET_GENERATE_ASPNET_CERTIFICATE='false', DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE='true',
                      DNS_SERVER_WEB_SERVICE_WWW_FOLDER_PATH=str(release / 'www'))
    sdk = subprocess.check_output([dotnet, '--version'], text=True).strip()
    require(sdk == '10.0.405', 'wrong .NET SDK')
    binary = work / 'bin/FeedEdits.dll'
    subprocess.run([dotnet, 'build', PROBE / 'FeedEdits.csproj', '-c', 'Release', '--disable-build-servers',
                    '-p:RestoreLockedMode=true', '-p:Deterministic=true', '-p:EnableSourceLink=false',
                    '-p:IncludeSourceRevisionInInformationalVersion=false', f'-p:PathMap={ROOT}=/_/project',
                    f'-p:ReferenceBin={release}', '-o', binary.parent], check=True)
    require(not (binary.parent / 'Microsoft.Bcl.Cryptography.dll').exists(), 'unexpected advisory dependency')
    for name, digest in manifest['build_sha256'].items():
        if name != 'Runner':
            require(sha((binary.parent / f'{name}.dll').read_bytes()) == digest, f'changed reference assembly {name}')
    return dotnet, binary, sdk


def capture(reference, outer_netns):
    require(os.readlink('/proc/self/ns/net') != outer_netns and socket.if_nameindex() == [(1, 'lo')],
            'use a disposable network namespace')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    with tempfile.TemporaryDirectory(dir=ROOT / '.reference') as temporary:
        work = Path(temporary)
        dotnet, binary, sdk = build(reference, work)
        wrong = json.loads(MANIFEST.read_bytes())
        wrong['build_sha256']['DnsServerCore'] = '0' * 64
        bad = work / 'wrong.json'
        bad.write_text(json.dumps(wrong))
        control = subprocess.run([dotnet, binary, outer_netns, bad, COMMON, work, '1'], capture_output=True,
                                 input=b'', timeout=8)
        require(control.returncode == 1 and b'Reference assembly digest mismatch: DnsServerCore' in control.stderr,
                'probe failed to reject substituted assembly identity')
        command = [dotnet, binary, outer_netns, MANIFEST, COMMON]
        return {'schema': 1, 'case': 'S04-LISTS-001', 'source_sha256': sources(), 'sdk': sdk,
                'probe_sha256': sha(binary.read_bytes()), 'assembly_control_rejected': True,
                'runs': [observe(command, work / str(i), mode) for i, mode in enumerate(('aba', 'ab') * 2)]}


def expected(mode):
    """Freeze the original observations independently of the Rust implementation."""
    def cached(marker, stamp):
        return [sha(body(marker)), stamp]

    def step(command, source, marker=None, cache=None, validator=None):
        row = dict(command=command, source=source, blocked=[marker] if marker else [], cache=cache or {})
        if command == 'refresh':
            row['validators'] = [validator] if validator else []
        return row

    start = [step('a', 'a'), step('refresh', 'a')]
    if mode == 'aba':
        obsolete = {'a': cached('obsolete', OLD)}
        start.extend([
            step('b', 'b'), step('a', 'a'),
            step('finish', 'a', 'obsolete', obsolete),
            step('refresh', 'a', 'obsolete', obsolete, OLD),
        ])
        source, marker = 'a', 'current'
        final = {'a': cached(marker, NEW)}
    else:
        old = {'a': cached('old', OLD)}
        obsolete = {'a': cached('obsolete', NEW)}
        start.extend([
            step('finish', 'a', 'old', old), step('refresh', 'a', 'old', old, OLD),
            step('b', 'b', 'old', old), step('finish', 'b', None, obsolete),
            step('refresh', 'b', None, obsolete),
        ])
        source, marker = 'b', 'replacement'
        final = obsolete | {'b': cached(marker, NEW)}
    return start + [
        step('finish', source, marker, final), step(marker, source, marker, final),
        step('refresh', source, marker, final, NEW), step('finish', source, marker, final),
    ]


def verify(result):
    require(result['schema'] == 1 and result['case'] == 'S04-LISTS-001'
            and result['source_sha256'] == sources() and result['sdk'] == '10.0.405'
            and len(bytes.fromhex(result['probe_sha256'])) == 32 and result['assembly_control_rejected'] is True,
            'feed-edit source or build changed')
    provenance = json.loads(COMMON.read_bytes())['provenance']
    assemblies = [row for row in provenance['assemblies'] if not row['identity'].startswith('AdvancedBlockingApp,')]
    pids = set()
    steps = 0
    for run, mode in zip(result['runs'], ('aba', 'ab') * 2, strict=True):
        require(run['mode'] == mode and len(run['processes']) == 2, 'missing schedule or restart')
        for process in run['processes']:
            pid = process['pid']
            require(type(pid) is int and pid > 0 and pid not in pids, 'reused management process')
            pids.add(pid)
            require(process['assemblies'] == assemblies and process['runtime'] == provenance['runtime']
                    and process['culture'] == provenance['culture'], 'original management runtime changed')
        for i, (actual, wanted) in enumerate(zip(run['steps'], expected(mode), strict=True)):
            require(same_record(actual, wanted), f'{mode} step {i}: management or publication observation differs')
            steps += 1
    return {'schedules': len(result['runs']), 'processes': len(pids), 'readbacks': steps,
            'marker_queries': steps * 4}


def verify_controls(result):
    """Challenge the URL, rule, HTTP and restart assertions on copied records."""
    altered = copy.deepcopy(result)
    aba, ab = altered['runs'][:2]
    for row, key, wrong, reason in (
        (aba['processes'][1], 'pid', aba['processes'][0]['pid'], 'reused management process'),
        (ab['processes'][0], 'assemblies', [], 'original management runtime changed'),
        (aba['steps'][2], 'source', 'a', 'aba step 2:'),
        (aba['steps'][4], 'blocked', [], 'aba step 4:'),
        (aba['steps'][5], 'validators', [], 'aba step 5:'),
        (ab['steps'][4], 'blocked', [], 'ab step 4:'),
        (ab['steps'][5], 'cache', ab['steps'][4]['cache'], 'ab step 5:'),
        (ab['steps'][8], 'blocked', ['obsolete'], 'ab step 8:'),
    ):
        saved = row[key]
        row[key] = wrong
        try:
            verify(altered)
        except ValueError as error:
            require(str(error).startswith(reason), f'control failed for the wrong reason: {error}')
        else:
            raise ValueError(f'accepted incorrect original observation: {reason}')
        row[key] = saved


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--capture', type=Path, help='directory containing pinned dotnet, DnsServer and TechnitiumLibrary')
    parser.add_argument('--report', type=Path, default=REPORT)
    parser.add_argument('--outer-netns', help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.capture and args.outer_netns is None:
        os.execvp('unshare', ['unshare', '-Urn', sys.executable, '-B', __file__, *sys.argv[1:],
                             '--outer-netns', os.readlink('/proc/self/ns/net')])
    if args.capture:
        (ROOT / '.reference').mkdir(exist_ok=True)
        result = capture(args.capture.resolve(strict=True), args.outer_netns)
    else:
        result = json.loads(args.report.read_bytes())
    summary = verify(result)
    verify_controls(result)
    if args.capture:
        with args.report.open('x') as output:
            json.dump(result, output, indent=2)
            output.write('\n')
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
