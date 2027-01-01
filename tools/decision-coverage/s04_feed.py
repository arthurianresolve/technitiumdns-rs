#!/usr/bin/env python3
"""Measure one live feed refresh per release daemon and check the persisted generation."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time

from s03_daemon_loopback_policy import ROOT, run, sha, llvm_tools

sys.path.insert(0, str(ROOT / 'tools/reference'))
from observe_feed_status import STATUS, stamp
from verify_feed_decisions import (
    CASES,
    OLD,
    ORIGINAL,
    is_refresh_source,
    refresh_spans,
    validate_current,
)

SOURCE = ROOT / 'crates/tdns-policy/src/refresh.rs'


def one(binary, folder, server, case, raw):
    warm, code, body, modified, _, _ = CASES[case]
    server.answer = (code, body, modified)
    server.requests = []
    config = folder / 'policy.json'
    config.write_text(json.dumps(dict(cache_directory='feeds', refresh_seconds=1,
        clients=['127.0.0.1/32'], feeds=[dict(id='a', url=f'http://127.0.0.1:{server.server_port}/a')])))
    log = raw.with_suffix('.log')
    with log.open('xb') as err:
        proc = subprocess.Popen([binary, '--admin-listen', '127.0.0.1:0', '--dns-listen', '127.0.0.1:0',
                                 '--blocking-config', config], cwd=folder, stdout=subprocess.DEVNULL, stderr=err,
                                env=dict(os.environ, LLVM_PROFILE_FILE=str(raw)))
        try:
            deadline = time.monotonic() + 6
            while proc.poll() is None and time.monotonic() < deadline:
                if len(STATUS.findall(log.read_text())) >= 2:
                    break
                time.sleep(0.01)
            else:
                raise ValueError(f'{case} missing completion: {log.read_text()}')
        finally:
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.wait(timeout=6)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise
    before, after = STATUS.findall(log.read_text())
    if (proc.returncode or server.requests != [OLD if warm else None] or before[1] != 'None'
            or after[1] == 'None' or before[3] != 'false' or after[3] != 'false'):
        raise ValueError((case, server.requests, log.read_text()))
    old, new = stamp(before[2]), stamp(after[2])
    if new is not None and new > stamp(after[1]):
        raise ValueError('publication follows the completed attempt')
    return dict(http=code, validator=server.requests[0], before=before[4], after=after[4],
                published=new is not None and new != old, publication_present=new is not None)


def capture(binary, work):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            if self.path != '/a':
                self.send_error(404)
                return
            self.server.requests.append(self.headers.get('If-Modified-Since'))
            code, data, modified = self.server.answer
            self.send_response(code)
            self.send_header('Content-Length', str(len(data)))
            if modified:
                self.send_header('Last-Modified', modified)
            self.end_headers()
            self.wfile.write(data)

    if socket.if_nameindex() != [(1, 'lo')]:
        raise ValueError('use a fresh unshare -Urn namespace')
    run('ip', 'link', 'set', 'lo', 'up')
    work.mkdir(mode=0o700)
    producer_paths = ('tools/decision-coverage/s04_feed.py',
                      'tools/reference/verify_feed_decisions.py')
    if subprocess.run(['git', 'diff', '--quiet', 'HEAD', '--', *producer_paths],
                      cwd=ROOT, check=False).returncode:
        raise ValueError('commit feed collector and verifier before capture')
    producer_commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    record = dict(binary_sha256=sha(binary), source_sha256=sha(SOURCE),
                  collector_sha256=sha(Path(__file__)),
                  inputs_sha256=sha(ROOT / 'tools/reference/verify_feed_decisions.py'),
                  producer_commit=producer_commit, trials=[{}, {}])
    with HTTPServer(('127.0.0.1', 0), Handler) as server:
        worker = threading.Thread(target=server.serve_forever)
        worker.start()
        try:
            for n, trial in enumerate(record['trials']):
                for case, (warm, *_) in CASES.items():
                    with tempfile.TemporaryDirectory(dir=work) as directory:
                        folder = Path(directory)
                        if warm:
                            seed = one(binary, folder, server, 'cold', work / f'seed-{case}-{n}.profraw')
                            if seed['after'] != ORIGINAL:
                                raise ValueError('seed did not publish the expected generation')
                        raw = work / f'{case}-{n}.profraw'
                        outcome = one(binary, folder, server, case, raw)
                        trial[case] = dict(outcome=outcome, profile_sha256=sha(raw))
                        print(n, case, outcome, flush=True)
        finally:
            server.shutdown()
            worker.join()
    (work / 'capture.json').write_text(json.dumps(record) + '\n')


def measure(binary, work, build_root):
    source = build_root / SOURCE.relative_to(ROOT)
    if source.read_bytes() != SOURCE.read_bytes():
        raise ValueError('compiled feed source differs')
    llvm = llvm_tools()
    spans = refresh_spans(source)
    report = json.loads((work / 'capture.json').read_bytes())
    if report['binary_sha256'] != sha(binary):
        raise ValueError('daemon differs')

    def process(item):
        n, case = item
        raw = work / f'{case}-{n}.profraw'
        row = report['trials'][n][case]
        if sha(raw) != row['profile_sha256']:
            raise ValueError('raw profile differs')
        profile = raw.with_suffix('.profdata')
        run(llvm / 'llvm-profdata', 'merge', raw, '-o', profile)
        data, = json.loads(run(llvm / 'llvm-cov', 'export', binary, f'-instr-profile={profile}', source))['data']
        function, = [f for f in data['functions'] if 'refresh_with_directory_sync' in f['name'] and f['count']]
        branches = [b for b in function['branches'] if is_refresh_source(function['filenames'][b[6]])
                    and spans[0][0] <= b[0] <= spans[-1][0]]
        row.update(occurrence=function['name'], calls=function['count'], spans=[b[:4] for b in branches],
                   counts=[b[4:6] for b in branches])

    with ThreadPoolExecutor(3) as pool:
        list(pool.map(process, [(n, case) for n in range(2) for case in CASES]))
    validate_current(ROOT, report)
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('work', type=Path)
    parser.add_argument('--build-root', type=Path, default=ROOT)
    parser.add_argument('--replay', action='store_true')
    args = parser.parse_args()
    binary, work = args.binary.resolve(), args.work.resolve()
    target = work / 'decisions.json'
    if not args.replay:
        capture(binary, work)
    report = measure(binary, work, args.build_root.resolve())
    if args.replay:
        if report != json.loads(target.read_bytes()):
            raise ValueError('feed replay changed')
    else:
        target.write_text(json.dumps(report, indent=2) + '\n')
