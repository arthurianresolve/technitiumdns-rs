#!/usr/bin/env python3
"""S04-LISTS-001 / Q047. Stop during a partial HTTP download and reopen A, B and A."""

import argparse
from contextlib import contextmanager
from email.parser import BytesHeaderParser
import hashlib
import json
from pathlib import Path
import re
import signal
import socket
import subprocess
import tempfile

import dns.message
import dns.rcode

from compare_policy_lists import require
from compare_resolver_validation import same_record
import native_stock_build
from observe_feed_status import STATUS, stamp
from replay_cname_policy_refresh import wait_for
from replay_resolver_service import channel, quiet
from verify_feed_decisions import A, B, OLD, NEW


ROOT = Path(__file__).resolve().parents[2]
REPORT = ROOT / 'evidence/s04/feed-status/interrupted-refresh.json'
PARTIAL = b'interrupted.lab.example.com\n'
STOPS = ('TERM', 'KILL', 'KILL', 'TERM')
SOURCES = ('replay_interrupted_feed.py', 'observe_feed_status.py', 'replay_cname_policy_refresh.py',
           'replay_resolver_service.py', 'verify_feed_decisions.py', 'native_stock_build.py')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def sources():
    return {path: sha(Path(__file__).with_name(path).read_bytes()) for path in SOURCES}


def request(server, path):
    conn, peer = server.accept()
    try:
        conn.settimeout(4)
        wire = b''
        while not wire.endswith(b'\r\n\r\n'):
            require(len(wire) < 8192, 'oversize HTTP request')
            chunk = conn.recv(8192)
            require(chunk, 'incomplete HTTP request')
            wire += chunk
        line, headers = wire.split(b'\r\n', 1)
        require(peer[0] == '127.0.0.1' and line == f'GET /{path} HTTP/1.1'.encode(),
                'feed request went to the wrong path')
        validators = BytesHeaderParser().parsebytes(headers).get_all('If-Modified-Since', [])
        require(len(validators) <= 1, 'duplicate feed validator')
        return conn, validators
    except BaseException:
        conn.close()
        raise


def send_body(conn, body, modified, *, remaining=0):
    headers = (f'HTTP/1.1 200 OK\r\nConnection: close\r\nLast-Modified: {modified}\r\n'
               f'Content-Length: {len(body) + remaining}\r\n\r\n')
    conn.sendall(headers.encode() + body)


def probes(address):
    """The isolated daemon has no resolver. An unblocked marker is refused."""
    observed = []
    with channel() as client:
        client.connect(address)
        for i, marker in enumerate((A, B, PARTIAL)):
            query = dns.message.make_query(marker.decode().strip(), 'A', id=2500 + i)
            client.send(query.to_wire())
            reply = dns.message.from_wire(client.recv(4096))
            require(query.is_response(reply) and not reply.answer, 'unexpected DNS marker response')
            observed.append(dns.rcode.to_text(reply.rcode()))
    return observed


def snapshot(folder):
    """Include unknown files so leftovers and staged replacements remain visible."""
    return {file.name: sha(file.read_bytes()) for file in (folder / 'feeds').iterdir()}


@contextmanager
def daemon(folder, binary, url, stage, stop):
    config, log = folder / 'policy.json', folder / f'{stage}.log'
    config.write_text(json.dumps({'cache_directory': 'feeds', 'refresh_seconds': 1,
                                  'feeds': [{'id': 'a', 'url': url}]}))
    cmd = [binary, '--admin-listen', '127.0.0.1:0', '--dns-listen', '127.0.0.1:0',
           '--blocking-config', config]
    with log.open('wb') as stream, subprocess.Popen(cmd, stdout=stream, stderr=subprocess.STDOUT) as proc:
        try:
            address = wait_for(log, proc, r'DNS listening on (127\.0\.0\.1):(\d+)\n')
            yield proc, log, (address[1], int(address[2]))
            proc.send_signal(getattr(signal, f'SIG{stop}'))
            require(proc.wait(timeout=5) == (-signal.SIGKILL if stop == 'KILL' else 0),
                    'unexpected daemon termination status')
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def statuses(log):
    diagnostics = [line for line in log.read_text().splitlines() if line.startswith('tdnsd: blocking feed ')]
    require(len(diagnostics) == 2 and all(STATUS.fullmatch(line) for line in diagnostics),
            'feed fetch failed or emitted unexpected diagnostics')
    return [{'attempt_ns': stamp(attempt), 'published_ns': stamp(published),
             'pending': pending == 'true', 'digest': digest}
            for _, attempt, published, pending, digest in STATUS.findall(log.read_text())]


def observe(folder, binary, stop):
    with socket.socket() as server:
        server.settimeout(5)
        server.bind(('127.0.0.1', 0))
        server.listen()
        base = f'http://127.0.0.1:{server.getsockname()[1]}/'
        slots = {path: 'a.1-' + sha((base + path).encode()) for path in ('a', 'b')}
        runs = []
        for stage, path in enumerate(('a', 'b', 'a')):
            row = {'source': path, 'stop': stop if stage == 0 else 'TERM'}
            held = None
            try:
                with daemon(folder, binary, base + path, stage, row['stop']) as (proc, log, address):
                    row['pid'] = proc.pid
                    conn, row['validators'] = request(server, path)
                    with conn:
                        row['before'] = probes(address)
                        offset = len(log.read_text())
                        if stage == 2:
                            conn.sendall(b'HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n')
                        else:
                            send_body(conn, A if stage == 0 else B, OLD if stage == 0 else NEW)
                    expected = sha(B if stage == 1 else A)
                    wait_for(log, proc, f'publication_pending_sync=false active_digest={expected}', offset)
                    row['after'] = probes(address)
                    row['files'] = snapshot(folder)
                    if stage == 0:
                        held, row['interrupted_validators'] = request(server, path)
                        # The complete marker line would block if admitted. Hold
                        # a further byte outstanding across the process exit.
                        send_body(held, PARTIAL, NEW, remaining=1)
                        row['during'] = probes(address)
                        quiet(held)
                row['exit_code'] = proc.returncode
                row['statuses'] = statuses(log)
                row['after_exit'] = snapshot(folder)
                runs.append(row)
            finally:
                if held is not None:
                    held.close()
        return {'slots': slots, 'processes': runs}


def verify(report):
    native_stock_build.validate(report['build'])
    require(report['case'] == 'S04-LISTS-001' and report['schema'] == 1
            and report['sources'] == sources() and report['dnspython'] == dns.__version__ == '2.9.2',
            'interrupted feed producer or inputs changed')
    for name, digest in report['sources'].items():
        source = f"{report['collector_commit']}:tools/reference/{name}"
        require(sha(subprocess.check_output(['git', 'show', source], cwd=ROOT)) == digest,
                f'uncommitted interrupted feed input: {name}')
    pids = set()
    absent = ['REFUSED'] * 3
    first = ['NXDOMAIN', 'REFUSED', 'REFUSED']
    second = ['REFUSED', 'NXDOMAIN', 'REFUSED']
    for run, stop in zip(report['runs'], STOPS, strict=True):
        slots = run['slots']
        require(set(slots) == {'a', 'b'} and len(set(slots.values())) == 2
                and all(re.fullmatch(r'a\.1-[a-f0-9]{64}', slot) for slot in slots.values()),
                'source-specific cache slots missing')
        initial, changed, reopened = run['processes']
        published = initial['statuses'][-1]['published_ns']
        previous = {}
        for stage, row in enumerate((initial, changed, reopened)):
            require(type(row['pid']) is int and row['pid'] > 0 and row['pid'] not in pids,
                    'reused feed process')
            pids.add(row['pid'])
            source = ('a', 'b', 'a')[stage]
            expected_stop = stop if stage == 0 else 'TERM'
            require(row['source'] == source and row['stop'] == expected_stop
                    and same_record(row['exit_code'], -9 if expected_stop == 'KILL' else 0)
                    and row['validators'] == ([OLD] if stage == 2 else []),
                    'restart source, termination or HTTP validator mismatch')
            require(row['before'] == (first if stage == 2 else absent)
                    and row['after'] == (second if stage == 1 else first),
                    'feed attribution changed during restart')
            if stage == 0:
                require(row['interrupted_validators'] == [OLD] and row['during'] == first,
                        'incomplete download superseded the published rules')
            files = row['files']
            require(files == row['after_exit'] and len(files) == min(stage + 1, 2)
                    and previous.items() <= files.items() and slots[source] in files
                    and all(re.fullmatch(r'[0-9a-f]{64}', item) for item in files.values()),
                    'saved source changed or extra staging file survived')
            previous = files
            before, after = row['statuses']
            require(same_record(before, {'attempt_ns': None, 'published_ns': published if stage == 2 else None,
                                         'pending': False, 'digest': sha(A) if stage == 2 else 'none'}),
                    'restart did not recover the expected publication')
            attempt = after['attempt_ns']
            require(type(attempt) is int and attempt > 0 and after['pending'] is False
                    and type(after['published_ns']) is int and 0 < after['published_ns'] <= attempt
                    and after['digest'] == sha(B if stage == 1 else A)
                    and after['published_ns'] == (published if stage == 2 else attempt // 10**9 * 10**9),
                    'publication time, pending sync, digest or attempt mismatch')
    return {'schedules': len(STOPS), 'processes': len(pids), 'dns_replies': len(STOPS) * 21,
            'interrupted_refreshes': len(STOPS), 'restored_304': len(STOPS)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stock', type=Path)
    parser.add_argument('--report', type=Path, default=REPORT)
    args = parser.parse_args()
    if not args.stock:
        print(json.dumps(verify(json.loads(args.report.read_bytes())), indent=2))
        return
    require(socket.if_nameindex() == [(1, 'lo')], 'use a disposable network namespace')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    build = native_stock_build.audit(args.stock)
    report = {'case': 'S04-LISTS-001', 'schema': 1, 'build': build, 'sources': sources(),
              'collector_commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
              'dnspython': dns.__version__, 'runs': []}
    for stop in STOPS:
        with tempfile.TemporaryDirectory() as work:
            report['runs'].append(observe(Path(work), args.stock / 'tdnsd', stop))
    native_stock_build.audit(args.stock, build)
    summary = verify(report)
    with args.report.open('x') as output:
        json.dump(report, output, indent=2)
        output.write('\n')
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
