"""Q047: observe real elapsed-hour original refresh, publication and restart.

This collector deliberately takes about an hour. It changes neither the
original clock nor timer fields. Shorter timers are not equivalent evidence.
Only normalized synthetic observations leave the private state directory.
"""

import argparse
from email.utils import formatdate
import json
import os
from pathlib import Path
import queue
import secrets
import socket
import time

from capture_feed_transitions import peer, validate_process
from compare_feed_edits import COMMON, MANIFEST, NEW, OLD, original, read
from compare_policy_lists import require
from replay_interrupted_feed import send_body, sha


def observe(args):
    require(os.readlink('/proc/self/ns/net') != args.outer_namespace
            and socket.if_nameindex() == [(1, 'lo')], 'use an isolated loopback namespace')
    folder = args.work
    folder.mkdir(exist_ok=False)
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
            require(step['command'] == action, 'periodic feed command order differs')
            step['cache'] = {urls.get(file.name, file.name):
                             dict(sha256=sha(file.read_bytes()), modified=formatdate(file.stat().st_mtime, usegmt=True))
                             for file in (folder / 'blocklists').iterdir()}
            step['elapsed_ms'] = round((time.monotonic() - started) * 1000)
            steps.append(step)

        with original(command, folder, upstream.port, password) as (process, meta):
            validate_process(meta)
            processes.append(meta)
            record('block')
            with upstream.pending()[0] as conn:
                send_body(conn, b'old.lab.example.com\n', OLD)
            record('finish')
            require(steps[-1]['blocked'] == ['old', 'canary'], 'periodic positive observer failed')
            record('checkpoint')
            accepted = time.monotonic()
            next_snapshot = accepted + 60
            deadline = accepted + 3800
            while True:
                require(process.poll() is None and not upstream.errors, 'periodic reference stopped or peer failed')
                require(time.monotonic() < deadline, 'periodic refresh did not arrive within its observation window')
                try:
                    conn, validators = upstream.subject.get(timeout=1)
                    break
                except queue.Empty:
                    if time.monotonic() >= next_snapshot:
                        record('snapshot')
                        print(json.dumps(dict(waiting_elapsed_ms=steps[-1]['elapsed_ms'],
                                              subject_requests=sum(r['source'] == 'subject' for r in upstream.requests))),
                              flush=True)
                        next_snapshot += 60
            periodic_wait_ms = round((time.monotonic() - accepted) * 1000)
            require(validators == [OLD], 'elapsed-hour request lost the accepted validator')
            with conn:
                record('snapshot')
                send_body(conn, b'current.lab.example.com\n', NEW)
            record('finish')
            upstream.quiet()

        with original(command, folder, upstream.port, password) as (process, meta):
            validate_process(meta)
            processes.append(meta)
            record('settled')
            record('refresh')
            with upstream.pending()[0] as conn:
                conn.sendall(b'HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n')
            record('finish')
            upstream.quiet()
        require(not upstream.errors, 'periodic peer failed: ' + repr(upstream.errors))
        result = dict(schema=1, case='S04-LISTS-001', mode='elapsed-hour', processes=processes,
                      steps=steps, peer_requests=upstream.requests,
                      namespace=os.readlink('/proc/self/ns/net'), outer_namespace=args.outer_namespace,
                      periodic_wait_ms=periodic_wait_ms, interval_hours=1,
                      scope='Unmodified original startup and elapsed-hour periodic refresh, '
                            'API/Core/cache/HTTP and restart only. No DNS wire or Rust scheduler parity claim.')
    require(not args.output.exists(), 'capture refuses to replace an observation')
    args.output.write_text(json.dumps(result, indent=2) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dotnet', required=True)
    parser.add_argument('--runner', required=True)
    parser.add_argument('--outer-namespace', required=True)
    parser.add_argument('--work', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    observe(parser.parse_args())
