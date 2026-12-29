"""Q047: hold a real original periodic response across configuration edits.

The manual-control trigger qualifies the observer without hourly credit. The
periodic trigger changes neither clock nor timer and takes about one hour.
Only normalized synthetic observations are written outside the private state.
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

from capture_feed_transitions import MODES, peer, validate_process
from compare_feed_edits import COMMON, MANIFEST, NEW, OLD, original, read
from compare_policy_lists import require
from replay_interrupted_feed import send_body, sha

EDITS = {'parser': ['allow'], 'parser-aba': ['allow', 'block'],
         'disabled': ['disabled'], 'enabled-aba': ['disabled', 'block'], 'unchanged': ['block']}


def observe(args):
    require(os.readlink('/proc/self/ns/net') != args.outer_namespace
            and socket.if_nameindex() == [(1, 'lo')], 'use an isolated loopback namespace')
    require(not args.output.exists(), 'capture refuses to replace an observation')
    folder = args.work
    folder.mkdir(exist_ok=False)
    progress = args.output.with_suffix('.progress.json')
    require(not progress.exists(), 'capture refuses to replace a checkpoint')
    password = secrets.token_hex(24)
    command = [args.dotnet, args.runner, args.outer_namespace, MANIFEST, COMMON]
    steps, processes = [], []
    started = time.monotonic()
    with peer() as upstream:
        urls = {sha(f'http://127.0.0.1:{upstream.port}/{name}'.encode()): name
                for name in ('subject', 'canary')}

        def result(state):
            return dict(schema=1, case='S04-LISTS-001/original-periodic-edits', mode=args.mode,
                        trigger=args.trigger, interval_hours=1, state=state,
                        processes=processes, steps=steps, peer_requests=upstream.requests.copy(),
                        namespace=os.readlink('/proc/self/ns/net'), outer_namespace=args.outer_namespace,
                        scope='Original API/Core/cache/HTTP and restart only. '
                              'Periodic trigger uses a real hour; manual-control has no hourly credit. '
                              'No Rust scheduler/API, DNS wire or independent review claim.')

        def record(action):
            print(action, file=process.stdin, flush=True)
            step = read(process)
            require(step['command'] == action, 'periodic-edit command order differs')
            step['cache'] = {urls.get(path.name, path.name):
                             dict(sha256=sha(path.read_bytes()), modified=formatdate(path.stat().st_mtime, usegmt=True))
                             for path in (folder / 'blocklists').iterdir()}
            step['elapsed_ms'] = round((time.monotonic() - started) * 1000)
            step['peer_request_count'] = len(upstream.requests)
            steps.append(step)
            # Retain normalized partial evidence if the first real periodic
            # discrepancy terminates the trial after an hour of waiting.
            progress.write_text(json.dumps(result('incomplete'), indent=2) + '\n')

        def publish(marker, modified):
            with upstream.pending()[0] as conn:
                send_body(conn, f'{marker}.lab.example.com\n'.encode(), modified)
            record('finish')

        with original(command, folder, upstream.port, password) as (process, meta):
            validate_process(meta)
            processes.append(meta)
            record('block')
            startup = time.monotonic()
            publish('old', OLD)
            startup_wait_ms = round((time.monotonic() - startup) * 1000)
            require(steps[-1]['blocked'] == ['old', 'canary'], 'periodic-edit positive control failed')
            if args.trigger == 'manual-control':
                record('refresh')
                held, validators = upstream.pending()
                wait_ms = None
            else:
                record('checkpoint')
                accepted = time.monotonic()
                snapshot_at = accepted + 60
                while True:
                    require(process.poll() is None and not upstream.errors, 'periodic-edit reference or peer failed')
                    require(time.monotonic() - accepted < 3800, 'periodic-edit request exceeded its window')
                    try:
                        held, validators = upstream.subject.get(timeout=1)
                        break
                    except queue.Empty:
                        if time.monotonic() >= snapshot_at:
                            record('snapshot')
                            print(json.dumps(dict(mode=args.mode, waiting_elapsed_ms=steps[-1]['elapsed_ms'],
                                                  peer_request_count=steps[-1]['peer_request_count'])), flush=True)
                            snapshot_at += 60
                wait_ms = round((time.monotonic() - accepted) * 1000)
            require(validators == [OLD], 'held periodic-edit request lost OLD validator')
            with held:
                record('snapshot')
                held_step = len(steps) - 1
                for edit in EDITS[args.mode]:
                    record(edit)
                    if args.mode == 'unchanged':
                        upstream.quiet()
                    elif edit == 'disabled':
                        record('finish')
                        upstream.quiet()
                    else:
                        publish('current', NEW)
                record('checkpoint')
                send_body(held, b'obsolete.lab.example.com\n', NEW)
            record('finish')
            record('block' if args.mode == 'disabled' else 'refresh')
            publish('current', NEW)
            upstream.quiet()

        before_restart = len(upstream.requests)
        with original(command, folder, upstream.port, password) as (process, meta):
            validate_process(meta)
            processes.append(meta)
            record('settled')
            ready_count = len(upstream.requests)
            record('refresh')
            with upstream.pending()[0] as conn:
                conn.sendall(b'HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n')
            record('finish')
            upstream.quiet()
        require(not upstream.errors, 'periodic-edit peer errors: ' + repr(upstream.errors))
        report = dict(result('complete'), initial_trigger='unmodified startup timer',
                      initial_timer_wait_ms=startup_wait_ms, periodic_wait_ms=wait_ms,
                      held_step=held_step,
                      restart_peer_counts=dict(before_start=before_restart, ready=ready_count,
                                               after_manual_refresh=len(upstream.requests)))
    args.output.write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dotnet', required=True)
    parser.add_argument('--runner', required=True)
    parser.add_argument('--outer-namespace', required=True)
    parser.add_argument('--work', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--mode', required=True, choices=MODES)
    parser.add_argument('--trigger', required=True, choices=('periodic', 'manual-control'))
    observe(parser.parse_args())
