#!/usr/bin/env python3
"""Check S04-LISTS-001 per-feed attempt and publication clocks across a daemon restart."""

import argparse
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import threading
import time

from compare_policy_lists import require
from compare_resolver_validation import same_record

ROOT = Path(__file__).resolve().parents[2]
REPORT = ROOT / 'evidence/s04/feed-status/daemon.json'
SCHEDULE = {'a': [(200, b'alpha.lab.example.com\n'), (200, b'next.lab.example.com\n'), (304, b'')],
            'b': [(200, b'bravo.lab.example.com\n'), (503, b''), (200, b'# comment only\n')]}
STAMP = r'(None|Some\(SystemTime \{ tv_sec: \d+, tv_nsec: \d+ \}\))'
STATUS = re.compile(r'tdnsd: blocking feed ([ab]): last_fetch_attempt=' + STAMP
                    + ' last_successful_publication=' + STAMP
                    + r' publication_pending_sync=(true|false) active_digest=(none|[0-9a-f]{64})')


def stamp(value):
    if value == 'None':
        return None
    sec, ns = map(int, re.findall(r'\d+', value))
    require(ns < 10**9, 'invalid nanoseconds')
    return sec * 10**9 + ns


def observe(binary, folder):
    requests = {name: [] for name in SCHEDULE}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            name = self.path.removeprefix('/')
            code, data = SCHEDULE[name][len(requests[name])]
            requests[name].append([code, time.time_ns()])
            self.send_response(code)
            self.send_header('Content-Length', str(len(data)))
            if code == 200:
                self.send_header('Last-Modified', 'Mon, 01 Jan 2024 00:00:00 GMT')
            self.end_headers()
            self.wfile.write(data)

    with HTTPServer(('127.0.0.1', 0), Handler) as server:
        worker = threading.Thread(target=server.serve_forever)
        worker.start()
        pids = []
        states = {name: [] for name in SCHEDULE}
        try:
            for index, interval in enumerate((1, 3600)):
                policy = folder / 'policy.json'
                policy.write_text(json.dumps(dict(cache_directory='feeds', refresh_seconds=interval,
                    clients=['127.0.0.1/32'], feeds=[dict(id=name, url=f'http://127.0.0.1:{server.server_port}/{name}')
                                                   for name in SCHEDULE])))
                log = folder / f'stderr-{index}'
                with log.open('xb') as err:
                    process = subprocess.Popen([binary, '--admin-listen', '127.0.0.1:0', '--dns-listen',
                                                '127.0.0.1:0', '--blocking-config', policy],
                                               stdout=subprocess.DEVNULL, stderr=err)
                    pids.append(process.pid)
                    try:
                        deadline = time.monotonic() + 8
                        while time.monotonic() < deadline and process.poll() is None:
                            rows = STATUS.findall(log.read_text())
                            if len(rows) >= (2 if index else 8):
                                break
                            time.sleep(0.02)
                        else:
                            raise ValueError(f'feed diagnostics missing: {log.read_text()}')
                        if index:
                            time.sleep(0.25)
                    finally:
                        if process.poll() is None:
                            process.terminate()
                        try:
                            process.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            process.kill()
                            process.wait()
                            raise
                require(process.returncode == 0, 'daemon shutdown failed')
                for name, attempt, published, pending, digest in STATUS.findall(log.read_text()):
                    states[name].append([stamp(attempt), stamp(published), pending == 'true', digest])
        finally:
            server.shutdown()
            worker.join()
    # Represent all clocks relative to the first whole second. Preserve nanoseconds.
    origin = min(rows[0][1] for rows in requests.values()) // 10**9 * 10**9
    for name in SCHEDULE:
        for row in requests[name]:
            row[1] -= origin
        for row in states[name]:
            for i in (0, 1):
                if row[i] is not None:
                    row[i] -= origin
    return dict(pids=pids, requests=requests, states=states)


def validate(report):
    require(report['case'] == 'S04-LISTS-001' and report['deviation'] == 'S04-FEED-STATUS'
            and len(report['runs']) == 2 and report['collector_sha256'] == sha256(Path(__file__).read_bytes()).hexdigest(),
            'feed status measurement identity differs')
    pids = [pid for run in report['runs'] for pid in run['pids']]
    require(len(pids) == len(set(pids)) == 4 and all(type(pid) is int and pid > 0 for pid in pids),
            'feed status needs four fresh processes')
    for run in report['runs']:
        require(run['requests'].keys() == run['states'].keys() == SCHEDULE.keys(), 'feed set changed')
        for name, schedule in SCHEDULE.items():
            first, *updates, restart = run['states'][name]
            require(same_record(first, [None, None, False, 'none']) and len(updates) == 3,
                    'initial feed state or event count differs')
            previous = -1
            for (code, body), (status, received), row in zip(schedule, run['requests'][name], updates, strict=True):
                attempt, published, pending, digest = row
                require(status == code and type(received) is int and type(attempt) is int
                        and previous < received <= attempt and pending is False, 'fetch clock or HTTP verdict differs')
                previous = attempt
                if code == 200 and not body.startswith(b'#'):
                    active = sha256(body).hexdigest()
                    accepted = attempt // 10**9 * 10**9
                require(type(published) is int and published == accepted and digest == active,
                        'publication changed without accepted rules')
            require(same_record(restart, [None, accepted, False, active]), 'restart invented a fetch or lost publication')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    args = parser.parse_args()
    require(socket.if_nameindex() == [(1, 'lo')], 'use a fresh unshare -Urn namespace')
    link, = json.loads(subprocess.check_output(['ip', '-j', 'link', 'show', 'lo']))
    if 'UP' not in link['flags']:
        subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    binary = args.binary.resolve()
    runs = []
    for _ in range(2):
        with tempfile.TemporaryDirectory() as work:
            runs.append(observe(binary, Path(work)))
    report = dict(case='S04-LISTS-001', deviation='S04-FEED-STATUS', runs=runs,
                  binary_sha256=sha256(binary.read_bytes()).hexdigest(),
                  collector_sha256=sha256(Path(__file__).read_bytes()).hexdigest())
    validate(report)
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
