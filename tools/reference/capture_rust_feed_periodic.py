"""Q047: observe the Rust daemon's real elapsed-hour feed schedule and recovery.

No clock, cache timestamp or timer is changed. DNS queries provide an observer
independent of the daemon's feed diagnostics. This collector takes about an hour.
"""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import queue
import re
import signal
import socket
import subprocess
import time

import dns.message
import dns.rcode

from capture_feed_transitions import peer
from compare_feed_edits import NEW, OLD
from compare_policy_lists import require
from replay_cname_policy_refresh import wait_for
from replay_interrupted_feed import sha, send_body


@contextmanager
def daemon(binary, folder, phase):
    log = folder / f'{phase}.log'
    command = [binary, '--admin-listen', '127.0.0.1:0', '--dns-listen', '127.0.0.1:0',
               '--blocking-config', folder / 'policy.json']
    with log.open('wb') as stream, subprocess.Popen(command, stdout=stream, stderr=subprocess.STDOUT) as process:
        try:
            address = wait_for(log, process, r'DNS listening on (127\.0\.0\.1):(\d+)\n')
            yield process, (address[1], int(address[2]))
            process.send_signal(signal.SIGTERM)
            require(process.wait(timeout=8) == 0, 'periodic Rust shutdown failed')
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)


def observe(args):
    require(os.readlink('/proc/self/ns/net') != args.outer_namespace
            and socket.if_nameindex() == [(1, 'lo')], 'use an isolated loopback namespace')
    folder = args.work
    folder.mkdir(exist_ok=False)
    require(not args.output.exists(), 'capture refuses to replace an observation')
    started = time.monotonic()
    require(1 <= args.interval_seconds <= 3600, 'periodic interval outside the controlled range')
    steps, processes = [], []
    with peer() as upstream:
        config = dict(cache_directory='feeds', refresh_seconds=args.interval_seconds,
                      feeds=[dict(id=name, url=f'http://127.0.0.1:{upstream.port}/{name}')
                             for name in ('subject', 'canary')])
        (folder / 'policy.json').write_text(json.dumps(config))

        def record(phase, address):
            replies = {}
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.settimeout(3)
                client.connect(address)
                for index, marker in enumerate(('old', 'current', 'canary')):
                    query = dns.message.make_query(f'{marker}.lab.example.com', 'A', id=2700 + index)
                    client.send(query.to_wire())
                    reply = dns.message.from_wire(client.recv(4096))
                    require(query.is_response(reply) and not reply.answer, 'unexpected periodic DNS response')
                    replies[marker] = dict(rcode=dns.rcode.to_text(reply.rcode()),
                                           flags=reply.flags, authority_count=len(reply.authority))
            cache, transient_files = {}, []
            for path in (folder / 'feeds').iterdir():
                try:
                    digest = sha(path.read_bytes())
                except FileNotFoundError:
                    transient_files.append(dict(name=path.name, state='renamed-during-observation'))
                    continue
                accepted = re.fullmatch(r'(subject|canary)\.[0-9]+-[0-9a-f]{64}', path.name)
                if accepted:
                    name = accepted[1]
                    require(name not in cache, 'duplicate accepted periodic cache identity')
                    cache[name] = digest
                else:
                    transient_files.append(dict(name=path.name, sha256=digest))
            step = dict(phase=phase, elapsed_ms=round((time.monotonic() - started) * 1000),
                        replies=replies, cache=cache, transient_files=transient_files,
                        peer_request_count=len(upstream.requests))
            steps.append(step)
            return step

        def published(address, marker):
            deadline = time.monotonic() + 5
            while True:
                step = record('publication-poll', address)
                if step['replies'][marker]['rcode'] == 'NXDOMAIN' and step['replies']['canary']['rcode'] == 'NXDOMAIN':
                    step['phase'] = 'published-' + marker
                    return
                require(time.monotonic() < deadline, 'periodic Rust publication not visible')
                time.sleep(.01)

        with daemon(args.daemon, folder, 'first') as (process, address):
            processes.append(process.pid)
            with upstream.pending()[0] as conn:
                send_body(conn, b'old.lab.example.com\n', OLD)
            published(address, 'old')
            accepted = time.monotonic()
            next_snapshot = accepted + 60
            while True:
                require(process.poll() is None and not upstream.errors, 'periodic Rust stopped or peer failed')
                require(time.monotonic() - accepted < args.interval_seconds + 200,
                        'periodic Rust request did not arrive')
                try:
                    conn, validators = upstream.subject.get(timeout=1)
                    break
                except queue.Empty:
                    if time.monotonic() >= next_snapshot:
                        record('waiting', address)
                        print(json.dumps(dict(waiting_elapsed_ms=steps[-1]['elapsed_ms'],
                                              subject_requests=sum(r['source'] == 'subject' for r in upstream.requests))),
                              flush=True)
                        next_snapshot += 60
            periodic_wait_ms = round((time.monotonic() - accepted) * 1000)
            require(validators == [OLD], 'elapsed-hour Rust request lost its validator')
            with conn:
                record('held-periodic', address)
                send_body(conn, b'current.lab.example.com\n', NEW)
            published(address, 'current')
            upstream.quiet()

        before_restart = len(upstream.requests)
        with daemon(args.daemon, folder, 'restart') as (process, address):
            processes.append(process.pid)
            record('restart', address)
            before = len(upstream.requests)
            time.sleep(min(6, args.interval_seconds / 4))
            upstream.quiet()
            require(len(upstream.requests) == before, 'warm restart fetched before its accepted interval')
            record('restart-quiet', address)
            restart_counts = dict(before_start=before_restart, ready=before,
                                  after_observation=len(upstream.requests))
        require(not upstream.errors, 'periodic Rust peer errors: ' + repr(upstream.errors))
        result = dict(schema=1, case='S04-LISTS-001', mode='rust-periodic', processes=processes,
                      daemon_sha256=sha(args.daemon.read_bytes()), interval_seconds=args.interval_seconds,
                      periodic_wait_ms=periodic_wait_ms, steps=steps, peer_requests=upstream.requests,
                      restart_peer_counts=restart_counts,
                      namespace=os.readlink('/proc/self/ns/net'), outer_namespace=args.outer_namespace,
                      scope='Real Rust daemon startup and elapsed-hour periodic feed refresh; '
                            'live DNS markers, cache file digests and per-phase restart HTTP counts. '
                            'The quiet window starts after readiness; startup HTTP is recorded separately. '
                            'No hot configuration API or slice acceptance claim.')
    args.output.write_text(json.dumps(result, indent=2) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--daemon', required=True, type=Path)
    parser.add_argument('--outer-namespace', required=True)
    parser.add_argument('--work', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--interval-seconds', type=int, default=3600,
                        help='Short runs are collector regressions; only 3600 qualifies the elapsed-hour schedule.')
    observe(parser.parse_args())
