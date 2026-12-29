#!/usr/bin/env python3
"""Replay S04-IMPACT-002 CNAME feed edits over one native resolver cache."""

import argparse
from contextlib import contextmanager
from email.utils import formatdate
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import re
import select
import signal
import socket
import subprocess
import tempfile
import time

import dns.message

import native_stock_build
from compare_policy_lists import require
from compare_resolver_validation import same_record
from replay_resolver_service import channel, quiet, target


ROOT = Path(__file__).resolve().parents[2]
FOLDER = ROOT / 'evidence/s04'
REPORT = FOLDER / 'cname-policy-refresh.json'
INPUTS = FOLDER / 'cname-inputs.json'
REFERENCE = FOLDER / 'cname-reference.json'
STATES = ('no-block', 'blocked-target', 'blocked-intermediate')
FEED = 'private-cname-source'
COUNTERS = ('requests', 'cache_hits', 'cache_misses', 'foreground_started',
            'upstream_exchange_attempts', 'stale_responses')
SCHEDULES = [STATES[i:] + STATES[:i + 1] for i in range(len(STATES))]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def fixture():
    spec = json.loads(INPUTS.read_bytes())
    original = json.loads(REFERENCE.read_bytes())
    require(original['input_sha256'] == digest(INPUTS.read_bytes()), 'CNAME fixture input drift')
    packets = {row['test']: row for row in original['packets'] if row['test'] in STATES}
    return spec, packets


def response_identity(message):
    """Preserve the complete decoded reply except for ID and aging answer TTLs."""
    message.id = 0
    for rrset in message.answer:
        rrset.ttl = 0
    return digest(message.to_text().encode())


def rule(spec, state):
    return next(row['blocked'] for row in spec['cases'] if row['name'] == state)


def feed_body(spec, state):
    return ((rule(spec, state) or 'unrelated.example.com') + '\n').encode()


class Feed(BaseHTTPRequestHandler):
    """Serve exactly one reviewed list per explicit handle_request call."""

    def log_message(self, *_):
        pass

    def do_GET(self):
        require(self.path == '/fixture', 'unexpected feed request')
        body = self.server.body
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Last-Modified', formatdate(1704067200 + self.server.stage, usegmt=True))
        self.end_headers()
        self.wfile.write(body)


def wait_for(log, process, pattern, offset=0):
    deadline = time.monotonic() + 6
    while time.monotonic() < deadline and process.poll() is None:
        match = re.search(pattern, log.read_text()[offset:])
        if match:
            return match
        time.sleep(0.01)
    raise RuntimeError(f'missing CNAME daemon observation: {pattern}')


@contextmanager
def daemon(binary, folder, resolver, policy):
    log = folder / 'daemon.log'
    command = [binary, '--admin-listen', '127.0.0.1:0', '--dns-listen', '127.0.0.1:0',
               '--resolver-config', resolver, '--blocking-config', policy]
    with log.open('wb') as stream, subprocess.Popen(command, stdout=stream, stderr=subprocess.STDOUT) as process:
        try:
            address = wait_for(log, process, r'DNS listening on (127\.0\.0\.1):(\d+)\n')
            yield process, log, (address[1], int(address[2]))
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise
        require(process.returncode == 0, 'daemon exited unsuccessfully')


def counters(log, process):
    offset = len(log.read_text())
    process.send_signal(signal.SIGUSR1)
    report = wait_for(log, process, r'resolver_counters version=1 mode=native\n((?:event=\w+ count=\d+\n){16})', offset)
    values = dict(re.findall(r'event=(\w+) count=(\d+)', report[1]))
    return [int(values[k]) for k in COUNTERS]


def explain(binary, policy, listener, spec, state):
    """Only detailed output may disclose the matching domain and feed ID."""
    alias, middle, end = spec['chain']
    cmd = [binary, 'policy', 'check', '--blocking-config', policy, '--client', '127.0.0.1',
           '--listener', f'{listener[0]}:{listener[1]}', '--name', alias, '--type', 'A',
           '--edns', '--cname', middle, '--cname', end]
    matched = rule(spec, state)
    for show in (False, True):
        result = subprocess.run(cmd + (['--show-rule'] if show else []), capture_output=True,
                                text=True, timeout=5, check=True)
        require(not result.stderr, 'unexpected policy check diagnostic')
        report = json.loads(result.stdout)
        require('http' not in result.stdout and '127.0.0.1' not in result.stdout,
                'policy check disclosed an endpoint')
        require(report['redacted'] is (not show) and same_record(report['matching_feeds'], int(bool(matched)))
                and report['verdict'] == ('block' if matched else 'pass')
                and report['targets_checked'] == (1 if matched == middle else 2)
                and report['rule_source'] == ('core' if matched else None),
                'saved policy check selected the wrong CNAME rule')
        if show:
            require(report['group'] is None and report['rule'] == matched
                    and report['feed_ids'] == ([FEED] if matched else None),
                    'incorrect private attribution')
        else:
            require(not {'group', 'rule', 'feed_ids'}.intersection(report)
                    and all(item not in result.stdout for item in [*spec['chain'], FEED]),
                    'default policy check disclosed private fields')
    return {'verdict': report['verdict'], 'targets_checked': report['targets_checked'],
            'redaction_checked': True, 'attribution_checked': True}


def exchange(client, peer, packet, unfiltered, sequence, start):
    """Use a fresh request ID for every read and serve only the complete chain."""
    ident = 18000 + sequence
    query = ident.to_bytes(2, 'big') + bytes.fromhex(packet['query_hex'])[2:]
    client.send(query)
    queries = []
    ready = select.select([client, peer], [], [], 4)[0]
    if peer in ready:
        wire, remote = peer.recvfrom(4096)
        upstream = dns.message.from_wire(wire)
        require(remote[0] == '127.0.0.1' and upstream.question == unfiltered.question
                and upstream.flags == 0x100, 'unexpected upstream question or source')
        queries.append(upstream.question[0].name.to_text())
        unfiltered.id = upstream.id
        peer.sendto(unfiltered.to_wire(), remote)
    ready = select.select([client, peer], [], [], 4)[0]
    require(ready == [client], 'extra peer work or missing client response')
    message = dns.message.from_wire(client.recv(4096))
    require(message.id == ident, 'uncorrelated CNAME reply')
    elapsed_ms = int((time.monotonic() - start) * 1000)
    quiet(peer)
    return {'id': ident, 'peer_questions': queries, 'elapsed_ms': elapsed_ms,
            'answer_ttls': [rrset.ttl for rrset in message.answer],
            'response_identity': response_identity(message)}


def capture(binary, spec, packets, schedule, folder):
    with channel() as peer, channel() as client, HTTPServer(('127.0.0.1', 0), Feed) as feed:
        feed.timeout = 5
        policy = folder / 'policy.json'
        policy.write_text(json.dumps({
            'server_name': spec['server_domain'], 'ttl': spec['block_ttl'],
            'cache_directory': 'feeds', 'refresh_seconds': 1, 'reporting': True,
            'clients': ['127.0.0.1/32'],
            'feeds': [{'id': FEED, 'url': f'http://127.0.0.1:{feed.server_port}/fixture',
                       'report_url': spec['feed_url']}],
        }))
        resolver = folder / 'resolver.json'
        resolver.write_text(json.dumps({'views': [{'clients': '127.0.0.1/32', 'default': target(peer)}]}))
        unfiltered = dns.message.from_wire(bytes.fromhex(packets['no-block']['response_hex']))
        phases = []
        with daemon(binary, folder, resolver, policy) as (process, log, listener):
            client.connect(listener)
            for i, state in enumerate(schedule):
                feed.stage = i
                feed.body = feed_body(spec, state)
                offset = len(log.read_text())
                feed.handle_request()
                fingerprint = digest(feed.body)
                wait_for(log, process, f'publication_pending_sync=false active_digest={fingerprint}', offset)
                saved = explain(binary, policy, listener, spec, state)
                if i == 0:
                    start = time.monotonic()
                reads = [exchange(client, peer, packets[state], unfiltered, 2 * i + j, start)
                         for j in range(2)]
                phases.append({'state': state, 'feed_sha256': fingerprint, 'saved_policy': saved,
                               'reads': reads, 'resolver_counts': counters(log, process)})
        quiet(peer)
        return {'pid': process.pid, 'phases': phases}


def verify(report):
    spec, packets = fixture()
    require(report['schema'] == 1 and report['case'] == 'S04-IMPACT-002'
            and report['reference_sha256'] == digest(REFERENCE.read_bytes())
            and report['collector_sha256'] == digest(Path(__file__).read_bytes())
            and report['counter_order'] == list(COUNTERS), 'CNAME refresh identity changed')
    native_stock_build.validate(report['build'])
    require(report['dnspython'] == dns.__version__ and report['dnspython'] == '2.9.2',
            'use the pinned DNS decoder')
    expected_collector = subprocess.check_output(
        ['git', 'show', f"{report['collector_commit']}:tools/reference/replay_cname_policy_refresh.py"],
        cwd=ROOT,
    )
    require(report['collector_sha256'] == digest(expected_collector), 'uncommitted collector')
    pids = set()
    for run, schedule in zip(report['runs'], SCHEDULES * 2, strict=True):
        require(type(run['pid']) is int and run['pid'] > 0 and run['pid'] not in pids, 'reused CNAME process')
        pids.add(run['pid'])
        previous = 0
        for i, (phase, state) in enumerate(zip(run['phases'], schedule, strict=True)):
            matched = rule(spec, state)
            expected = dns.message.from_wire(bytes.fromhex(packets[state]['response_hex']))
            require(phase['state'] == state and phase['feed_sha256'] == digest(feed_body(spec, state))
                    and same_record(phase['saved_policy'], {
                        'verdict': 'block' if matched else 'pass',
                        'targets_checked': 1 if matched == spec['chain'][1] else 2,
                        'redaction_checked': True, 'attribution_checked': True,
                    }), 'feed or saved policy observation changed')
            identity = response_identity(expected)
            for j, read in enumerate(phase['reads']):
                sequence = 2 * i + j
                age = read['elapsed_ms']
                require(read['id'] == 18000 + sequence and type(age) is int and previous <= age < 20_000
                        and read['response_identity'] == identity,
                        f'{state}: reply differs from the original or time bound')
                previous = age
                require(read['peer_questions'] == ([spec['chain'][0] + '.'] if sequence == 0 else []),
                        f'{state}: cold or warm peer work differs')
                require(len(read['answer_ttls']) == len(expected.answer)
                        and all(type(ttl) is int and spec['ttl'] - age // 1000 - 1 <= ttl
                                <= spec['ttl'] - max(0, age // 1000 - 1)
                                for ttl in read['answer_ttls']), f'{state}: CNAME TTL outside elapsed interval')
            total = 2 * (i + 1)
            require(len(phase['reads']) == 2 and same_record(phase['resolver_counts'], [total, total - 1, 1, 1, 1, 0]),
                    f'{state}: resolver hits, misses or exchanges differ')
    return {'daemons': len(pids), 'replies': len(pids) * 8, 'cache_hits': len(pids) * 7,
            'physical_peer_questions': len(pids), 'policy_checks': len(pids) * 8}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stock', type=Path, help='capture with a native_stock_build.py directory inside unshare -Urn')
    parser.add_argument('--report', type=Path, default=REPORT)
    args = parser.parse_args()
    if not args.stock:
        print(json.dumps(verify(json.loads(args.report.read_bytes())), indent=2))
        return
    require(socket.if_nameindex() == [(1, 'lo')], 'use a disposable network namespace')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    source = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    spec, packets = fixture()
    build = native_stock_build.audit(args.stock)
    binary = (args.stock / 'tdnsd').resolve(strict=True)
    report = {
        'schema': 1, 'case': 'S04-IMPACT-002', 'collector_commit': source, 'build': build,
        'reference_sha256': digest(REFERENCE.read_bytes()),
        'collector_sha256': digest(Path(__file__).read_bytes()),
        'dnspython': dns.__version__,
        'counter_order': list(COUNTERS), 'runs': [],
    }
    for schedule in SCHEDULES * 2:
        with tempfile.TemporaryDirectory() as work:
            report['runs'].append(capture(binary, spec, packets, schedule, Path(work)))
    native_stock_build.audit(args.stock, build)
    summary = verify(report)
    with args.report.open('x') as output:
        json.dump(report, output, indent=2)
        output.write('\n')
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
