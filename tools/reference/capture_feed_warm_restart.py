"""Observe the original's automatic warm restart, without a manual refresh.

Uses the unchanged FeedPeriodic host and its real one-hour setting. Both
initial and restarted requests come from the unmodified startup timer.
"""

import argparse
from email.utils import formatdate
import json
import os
from pathlib import Path
import secrets
import socket
import time

from capture_feed_transitions import peer, validate_process
from compare_feed_edits import COMMON, MANIFEST, NEW, original, read
from compare_policy_lists import require
from replay_interrupted_feed import send_body, sha


def observe(args):
    require(os.readlink('/proc/self/ns/net') != args.outer_namespace
            and socket.if_nameindex() == [(1, 'lo')], 'use an isolated loopback namespace')
    folder = args.work
    folder.mkdir(exist_ok=False)
    require(not args.output.exists(), 'capture refuses to replace an observation')
    password = secrets.token_hex(24)
    command = [args.dotnet, args.runner, args.outer_namespace, MANIFEST, COMMON]
    steps, processes = [], []
    started = time.monotonic()
    with peer() as upstream:
        urls = {sha(f'http://127.0.0.1:{upstream.port}/{name}'.encode()): name
                for name in ('subject', 'canary')}

        def record(action):
            print(action, file=process.stdin, flush=True)
            step = read(process)
            require(step['command'] == action, 'warm restart command order differs')
            step['cache'] = {urls.get(path.name, path.name):
                             dict(sha256=sha(path.read_bytes()), modified=formatdate(path.stat().st_mtime, usegmt=True))
                             for path in (folder / 'blocklists').iterdir()}
            step['elapsed_ms'] = round((time.monotonic() - started) * 1000)
            steps.append(step)

        with original(command, folder, upstream.port, password) as (process, meta):
            validate_process(meta)
            processes.append(meta)
            record('block')
            with upstream.pending()[0] as conn:
                send_body(conn, b'current.lab.example.com\n', NEW)
            record('finish')
            upstream.quiet()

        with original(command, folder, upstream.port, password) as (process, meta):
            validate_process(meta)
            processes.append(meta)
            record('settled')
            restarted = time.monotonic()
            conn, validators = upstream.pending()
            restart_wait_ms = round((time.monotonic() - restarted) * 1000)
            require(validators == [NEW], 'warm original restart lost its accepted validator')
            with conn:
                record('snapshot')
                conn.sendall(b'HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n')
            record('finish')
            upstream.quiet()
        require(not upstream.errors, 'warm original peer failed: ' + repr(upstream.errors))
        result = dict(schema=1, case='S04-LISTS-001', mode='automatic-warm-restart', processes=processes,
                      steps=steps, peer_requests=upstream.requests,
                      namespace=os.readlink('/proc/self/ns/net'), outer_namespace=args.outer_namespace,
                      restart_wait_ms=restart_wait_ms, interval_hours=1,
                      scope='Original Core aggregate update clock, current marker/cache recovery and '
                            'automatic startup refresh after warm restart. No manual refresh, clock mutation, '
                            'per-feed internal clock or DNS wire parity claim.')
    args.output.write_text(json.dumps(result, indent=2) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dotnet', required=True)
    parser.add_argument('--runner', required=True)
    parser.add_argument('--outer-namespace', required=True)
    parser.add_argument('--work', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    observe(parser.parse_args())
