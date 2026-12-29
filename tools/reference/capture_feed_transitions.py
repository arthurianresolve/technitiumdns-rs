"""Q047: observe list-role and per-source enable edits across a held original refresh.

A second feed stays enabled as an independent observer control. The original
supports allow-list URLs prefixed with '!' and disabled entries prefixed '#'.
Only normalized settings, rule membership, validators and file digests leave
the private capture directory. Credentials never enter the result.
"""

import argparse
from contextlib import contextmanager
from email.parser import BytesHeaderParser
from email.utils import formatdate
import json
import os
from pathlib import Path
import queue
import secrets
import socket
import threading

from compare_feed_edits import COMMON, MANIFEST, NEW, OLD, original, read
from compare_policy_lists import require
from replay_interrupted_feed import send_body, sha

MODES = ('parser', 'parser-aba', 'disabled', 'enabled-aba', 'unchanged')


def validate_process(meta):
    manifest = json.loads(MANIFEST.read_bytes())
    common = json.loads(COMMON.read_bytes())
    expected = {name: manifest['build_sha256'][name]
                for name in ('DnsServerCore', 'TechnitiumLibrary.Net')}
    expected['DnsServerCore.ApplicationCommon'] = next(
        row['sha256'] for row in common['provenance']['assemblies']
        if row['identity'].startswith('DnsServerCore.ApplicationCommon, '))
    observed = {row['identity'].split(', ', 1)[0]: row['sha256'] for row in meta['assemblies']}
    require(observed == expected and meta['runtime'] == '10.0.16' and meta['culture'] == 'en-US',
            'feed-transition reference build differs')


class FeedPeer:
    def __init__(self):
        self.listener = socket.socket()
        self.listener.bind(('127.0.0.1', 0))
        self.listener.listen()
        self.listener.settimeout(.05)
        self.port = self.listener.getsockname()[1]
        self.requests = []
        self.subject = queue.Queue()
        self.errors = []
        self.stop = threading.Event()
        self.worker = threading.Thread(target=self.serve, daemon=True)

    def serve(self):
        while not self.stop.is_set():
            try:
                conn, remote = self.listener.accept()
            except socket.timeout:
                continue
            try:
                conn.settimeout(4)
                wire = b''
                while not wire.endswith(b'\r\n\r\n'):
                    require(len(wire) < 8192, 'oversize feed request')
                    chunk = conn.recv(8192)
                    require(chunk, 'incomplete feed request')
                    wire += chunk
                line, headers = wire.split(b'\r\n', 1)
                require(remote[0] == '127.0.0.1' and line in
                        (b'GET /subject HTTP/1.1', b'GET /canary HTTP/1.1'), 'wrong feed endpoint')
                validators = BytesHeaderParser().parsebytes(headers).get_all('If-Modified-Since', [])
                require(len(validators) <= 1, 'duplicate feed validator')
                source = 'subject' if b'/subject ' in line else 'canary'
                self.requests.append(dict(source=source, validators=validators))
                if source == 'subject':
                    self.subject.put((conn, validators))
                else:
                    require(validators in ([], [OLD]), 'canary validator differs')
                    with conn:
                        if validators:
                            conn.sendall(b'HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n')
                        else:
                            send_body(conn, b'canary.lab.example.com\n', OLD)
            except Exception as error:
                conn.close()
                self.errors.append(f'{type(error).__name__}: {error}')

    def pending(self):
        return self.subject.get(timeout=8)

    def quiet(self):
        try:
            conn, _ = self.subject.get(timeout=.15)
        except queue.Empty:
            return
        conn.close()
        raise ValueError('configuration edit initiated an unexpected subject fetch')


@contextmanager
def peer():
    instance = FeedPeer()
    instance.worker.start()
    try:
        yield instance
    finally:
        instance.stop.set()
        instance.worker.join(timeout=5)
        instance.listener.close()
        while not instance.subject.empty():
            instance.subject.get_nowait()[0].close()
        require(not instance.worker.is_alive(), 'feed observer retained a worker')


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
            require(step['command'] == action, 'feed transition command order differs')
            step['cache'] = {urls.get(file.name, file.name):
                             dict(sha256=sha(file.read_bytes()), modified=formatdate(file.stat().st_mtime, usegmt=True))
                             for file in (folder / 'blocklists').iterdir()}
            steps.append(step)

        def refresh():
            record('refresh')
            conn, validators = upstream.pending()
            steps[-1]['subject_validators'] = validators
            return conn

        with original(command, folder, upstream.port, password) as (process, meta):
            validate_process(meta)
            processes.append(meta)
            record('block')
            with refresh() as prime:
                send_body(prime, b'old.lab.example.com\n', OLD)
            record('finish')
            require('canary' in steps[-1]['blocked'], 'positive canary observer did not fire')
            with refresh() as held:
                edits = {'parser': ['allow'], 'parser-aba': ['allow', 'block'],
                         'disabled': ['disabled'], 'enabled-aba': ['disabled', 'block'],
                         'unchanged': ['block']}[args.mode]
                for edit in edits:
                    record(edit)
                upstream.quiet()
                send_body(held, b'obsolete.lab.example.com\n', NEW)
            record('finish')
            if args.mode == 'disabled':
                record('block')
            with refresh() as current:
                send_body(current, b'current.lab.example.com\n', NEW)
            record('finish')
            upstream.quiet()

        with original(command, folder, upstream.port, password) as (process, meta):
            validate_process(meta)
            processes.append(meta)
            record('settled')
            with refresh() as cached:
                cached.sendall(b'HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n')
            record('finish')
            upstream.quiet()
        require(not upstream.errors, 'feed observer failed: ' + repr(upstream.errors))
        result = dict(schema=1, case='S04-LISTS-001', mode=args.mode, processes=processes,
                      steps=steps, peer_requests=upstream.requests,
                      namespace=os.readlink('/proc/self/ns/net'), outer_namespace=args.outer_namespace,
                      scope='Pinned original management API and internal core list state; no DNS wire parity or slice acceptance claim.')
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
