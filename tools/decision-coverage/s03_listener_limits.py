#!/usr/bin/env python3
"""Exercise accept retry, PROXY trust and HTTP/2 flow control on loopback."""

import argparse
import json
import lzma
import os
from pathlib import Path
import resource
import select
import signal
import socket
import ssl
import subprocess
import tempfile
import time

import s03_matrix as matrix
import s03_streams as streams
from s03_listener_stimuli import CASES, listener_expected, listener_inputs


ROOT = matrix.ROOT
REPORT = ROOT / 'evidence/s03/daemon-listeners.json'
ADDRESS = ('127.0.0.1', 54053)


def accept_retry(process, variant):
    # Only this child has a reduced soft limit. Existing descriptors stay
    # open. Restore it before shutdown so the profile can be written.
    previous = resource.prlimit(process.pid, resource.RLIMIT_NOFILE)
    resource.prlimit(process.pid, resource.RLIMIT_NOFILE, (3, previous[1]))
    events = []
    try:
        with socket.create_connection(ADDRESS, timeout=2):
            while not events or events[-1] < (1 if variant == 'first' else 4):
                if not select.select([process.stderr], [], [], 3)[0]:
                    raise ValueError('missing accept retry')
                line = process.stderr.readline()
                if not line.startswith(b'DNS TCP accept backoff ') or b'(os error 24)' not in line:
                    raise ValueError(f'unexpected listener error {line}')
                events.append(int(line.split(b':')[0].split()[-1]))
    finally:
        resource.prlimit(process.pid, resource.RLIMIT_NOFILE, previous)
    return events


def h2_exchange(tcp, variant):
    from h2.config import H2Configuration
    from h2.connection import H2Connection
    from h2.events import DataReceived, ResponseReceived, SettingsAcknowledged, StreamEnded, StreamReset
    from h2.settings import SettingCodes

    context = ssl.create_default_context(cafile='cert')
    context.set_alpn_protocols(['h2'])
    with context.wrap_socket(tcp, server_hostname='s03.invalid') as sock:
        connection = H2Connection(config=H2Configuration(client_side=True))
        connection.initiate_connection()
        connection.update_settings({SettingCodes.INITIAL_WINDOW_SIZE: 0 if variant == 'blocked' else 65535})
        if variant != 'empty':
            connection.send_headers(1, [(b':method', b'POST'), (b':scheme', b'https'),
                                        (b':authority', b's03.invalid'), (b':path', b'/dns-query'),
                                        (b'content-type', b'application/dns-message')])
            connection.send_data(1, matrix.question('plain'), end_stream=True)
        sock.sendall(connection.data_to_send())
        status = None
        response = bytearray()
        while data := sock.recv(16384):
            for event in connection.receive_data(data):
                if variant == 'empty' and isinstance(event, SettingsAcknowledged):
                    connection.close_connection()
                    sock.sendall(connection.data_to_send())
                    return ['settings']
                if isinstance(event, ResponseReceived):
                    status = int(dict(event.headers)[b':status'])
                elif isinstance(event, DataReceived):
                    response.extend(event.data)
                elif isinstance(event, StreamEnded):
                    return [status, response.hex()]
                elif isinstance(event, StreamReset) and event.error_code == 8 and not response:
                    return [status, 'cancel']
            sock.sendall(connection.data_to_send())
    raise ValueError('incomplete HTTP/2 exchange')


def exchange(process, transport, variant):
    if variant in ('first', 'fourth'):
        return accept_retry(process, variant)
    with socket.create_connection(ADDRESS, timeout=3) as tcp:
        if transport == 'doh2':
            return h2_exchange(tcp, variant)
        tcp.settimeout(0.3)
        try:
            if tcp.recv(1) == b'':
                return 'eof'
        except socket.timeout:
            return 'pending'
        raise ValueError('unexpected PROXY response')


def capture(binary, work, case, raw):
    mode, transport, variant = case.split('/')
    args = streams.command(mode, transport, variant, work)
    if variant == 'untrusted':
        args[args.index('--proxy-trust') + 1] = '127.0.0.2'
    args.extend(['--dns-request-timeout-ms', '500'])
    process = subprocess.Popen([binary, *args], cwd=work, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               bufsize=0, env=dict(os.environ, LLVM_PROFILE_FILE=str(raw)))
    try:
        for _ in range(2):
            if b'54053' in process.stdout.readline():
                break
        else:
            raise ValueError('listener unavailable')
        result = exchange(process, transport, variant)
        time.sleep(0.25)
        process.send_signal(signal.SIGTERM)
        _, err = process.communicate(timeout=6)
        if err or process.returncode:
            raise ValueError(f'{case} shutdown failure: {err}')
        return result
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, default=matrix.BINARY)
    parser.add_argument('--replay', type=Path)
    args = parser.parse_args()
    base = json.loads(matrix.MAP.read_bytes())
    binary = args.binary.resolve()
    llvm = matrix.llvm_tools()
    if (matrix.sha(binary) != base['binary_sha256']
            or matrix.run('git', 'rev-parse', 'HEAD:crates').strip() != base['crate_tree']):
        raise ValueError('release identity changed')
    if args.replay:
        work = args.replay.resolve()
        record = json.loads(REPORT.read_text())
    else:
        import h2
        if socket.if_nameindex() != [(1, 'lo')] or h2.__version__ != '4.3.0':
            raise ValueError('capture requires unshare -Urn and h2 4.3.0')
        matrix.run('ip', 'link', 'set', 'lo', 'up')
        work = Path(tempfile.mkdtemp(prefix='s03-listeners.', dir=ROOT / '.reference'))
        print(work, flush=True)
        matrix.run('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
                   '-nodes', '-days', '1', '-subj', '/CN=s03.invalid', '-addext', 'subjectAltName=DNS:s03.invalid',
                   '-keyout', work / 'key', '-out', work / 'cert')
        record = dict(inputs=listener_inputs(ROOT), certificate_sha256=matrix.sha(work / 'cert'),
                      h2=h2.__version__, trials=[{}, {}])
    os.chdir(work)
    if record['inputs'] != listener_inputs(ROOT) or record['certificate_sha256'] != matrix.sha(work / 'cert'):
        raise ValueError('listener inputs changed')
    with lzma.open(work / 'profiles.xz', 'rb' if args.replay else 'xb') as archive:
        for n, trial in enumerate(record['trials']):
            for case in CASES:
                with tempfile.TemporaryDirectory() as tmp:
                    raw = Path(tmp) / 'daemon.profraw'
                    if args.replay:
                        raw.write_bytes(archive.read(int.from_bytes(archive.read(4), 'big')))
                        outcome = trial[case]['outcome']
                    else:
                        outcome = capture(binary, work, case, raw)
                        archive.write(raw.stat().st_size.to_bytes(4, 'big'))
                        archive.write(raw.read_bytes())
                    if outcome != listener_expected(case):
                        raise ValueError(f'{case} outcome differs: {outcome}')
                    row = dict(profile_sha256=matrix.sha(raw), outcome=outcome,
                               counts=matrix.branches(raw, binary, llvm, base['sites']))
                    if args.replay and row != trial[case]:
                        raise ValueError(f'{case} replay differs')
                    trial[case] = row
                    print(n, case, flush=True)
        if args.replay and archive.read(1):
            raise ValueError('unexpected trailing profile')
    if not args.replay:
        (work / 'observations.json').write_text(json.dumps(record, separators=(',', ':')) + '\n')
    print(len(CASES) * 2, 'profiles')


if __name__ == '__main__':
    main()
