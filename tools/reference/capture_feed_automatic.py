"""Q047: observe the original startup timer and edit-triggered refresh overlap.

No reference clock or timer is changed. The startup timer primes the cache;
the next manual download stays held across settings edits with updates enabled.
Only normalized synthetic observations leave the private state directory.
"""

import argparse
from email.utils import formatdate
import json
import os
from pathlib import Path
import secrets
import socket
import time

from capture_feed_transitions import MODES, peer, validate_process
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
    with peer() as upstream:
        urls = {sha(f'http://127.0.0.1:{upstream.port}/{name}'.encode()): name
                for name in ('subject', 'canary')}

        def record(action):
            print(action, file=process.stdin, flush=True)
            step = read(process)
            require(step['command'] == action, 'automatic feed command order differs')
            step['cache'] = {urls.get(file.name, file.name):
                             dict(sha256=sha(file.read_bytes()), modified=formatdate(file.stat().st_mtime, usegmt=True))
                             for file in (folder / 'blocklists').iterdir()}
            steps.append(step)

        def publish(marker, modified):
            with upstream.pending()[0] as conn:
                send_body(conn, f'{marker}.lab.example.com\n'.encode(), modified)
            record('finish')

        with original(command, folder, upstream.port, password) as (process, meta):
            validate_process(meta)
            processes.append(meta)
            record('block')
            started = time.monotonic()
            # No manual refresh: wait for the real five-second startup timer.
            publish('old', OLD)
            initial_timer_wait_ms = round((time.monotonic() - started) * 1000)
            require('canary' in steps[-1]['blocked'], 'automatic positive canary did not fire')
            record('refresh')
            with upstream.pending()[0] as held:
                edits = {'parser': ['allow'], 'parser-aba': ['allow', 'block'],
                         'disabled': ['disabled'], 'enabled-aba': ['disabled', 'block'],
                         'unchanged': ['block']}[args.mode]
                for edit in edits:
                    record(edit)
                    if args.mode == 'unchanged':
                        upstream.quiet()
                    elif edit == 'disabled':
                        # The automatic forced update completes via the canary only.
                        record('finish')
                        upstream.quiet()
                    else:
                        # Complete the edit's newer refresh before the older response.
                        publish('current', NEW)
                record('checkpoint')
                send_body(held, b'obsolete.lab.example.com\n', NEW)
            record('finish')
            if args.mode == 'disabled':
                record('block')
            else:
                record('refresh')
            publish('current', NEW)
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
        require(not upstream.errors, 'automatic feed observer failed: ' + repr(upstream.errors))
        result = dict(schema=1, case='S04-LISTS-001', mode=args.mode, processes=processes,
                      steps=steps, peer_requests=upstream.requests,
                      namespace=os.readlink('/proc/self/ns/net'), outer_namespace=args.outer_namespace,
                      initial_trigger='unmodified startup timer', initial_timer_wait_ms=initial_timer_wait_ms,
                      scope='Automatic-update-enabled original API/Core/cache/HTTP observation. '
                            'Startup timer and edit-triggered overlap only; no hourly expiry or DNS wire claim.')
    require(not args.output.exists(), 'capture refuses to replace an observation')
    args.output.write_text(json.dumps(result, indent=2) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dotnet', required=True)
    parser.add_argument('--runner', required=True)
    parser.add_argument('--outer-namespace', required=True)
    parser.add_argument('--work', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--mode', required=True, choices=MODES)
    observe(parser.parse_args())
