#!/usr/bin/env python3
"""Capture fresh S03 application verdicts and isolated profiles, one namespace per suite."""

import argparse
import gzip
import json
import os
from pathlib import Path
import socket
import tempfile

import s03_matrix as matrix
import s03_streams as streams
import s03_admission as admission
import s03_upstreams as upstreams
import s03_listener_limits as listeners

from s03_daemon_loopback_policy import ROOT, run, sha


SUITES = {
    'matrix': (matrix, matrix.expected, matrix.inputs),
    'streams': (streams, streams.stream_expected, streams.stream_inputs),
    'admission': (admission, admission.admission_expected, admission.admission_inputs),
    'upstreams': (upstreams, upstreams.upstream_expected, upstreams.upstream_inputs),
    'listeners': (listeners, listeners.listener_expected, listeners.listener_inputs),
}


def setup(work, suite):
    if socket.if_nameindex() != [(1, 'lo')]:
        raise ValueError('capture requires a fresh unshare -Urn namespace')
    versions = {}
    if suite in (streams, admission):
        import aioquic
        if aioquic.__version__ != '1.3.0':
            raise ValueError('expected aioquic 1.3.0')
        versions['aioquic'] = aioquic.__version__
    if suite in (upstreams, listeners):
        import h2
        if h2.__version__ != '4.3.0':
            raise ValueError('expected h2 4.3.0')
        versions['h2'] = h2.__version__
    if suite is upstreams:
        upstreams.setup(work)
    else:
        run('ip', 'link', 'set', 'lo', 'up')
        if suite is admission:
            run('ip', 'link', 'set', 'lo', 'multicast', 'on')
        if suite is matrix:
            run('ip', 'addr', 'add', '192.0.2.1/32', 'dev', 'lo')
            run('ip', '-6', 'addr', 'add', 'fe80::53/64', 'dev', 'lo', 'nodad')
            (work / 'empty').touch()
        run('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
            '-nodes', '-days', '1', '-subj', '/CN=s03.invalid', '-addext', 'subjectAltName=DNS:s03.invalid',
            '-keyout', work / 'key', '-out', work / 'cert')
    return versions


def capture(group, binary, output):
    suite, expected, inputs = SUITES[group]
    output.mkdir(mode=0o700)
    identity = sha(binary)
    with tempfile.TemporaryDirectory(dir=output) as directory:
        work = Path(directory)
        versions = setup(work, suite)
        record = dict(inputs=inputs(ROOT), binary_sha256=identity, certificate_sha256=sha(work / 'cert'),
                      collector_sha256=sha(Path(__file__)), trials=[{}, {}], **versions)
        os.chdir(work)
        for n, trial in enumerate(record['trials']):
            for i, case in enumerate(suite.CASES):
                raw = work / 'daemon.profraw'
                if suite is matrix:
                    result = suite.capture(case, work, raw, binary)
                elif suite is streams:
                    result = suite.capture(case, work, binary, raw)
                else:
                    result = suite.capture(binary, work, case, raw)
                if result != expected(case):
                    raise ValueError(f'{case} outcome differs: {result!r} expected {expected(case)!r}')
                trial[case] = dict(profile_sha256=sha(raw), outcome=result)
                (output / f'{n}-{i}.gz').write_bytes(gzip.compress(raw.read_bytes(), compresslevel=1))
                raw.unlink()
                print(n, case, flush=True)
        os.chdir(output)
    if sha(binary) != identity or record['inputs'] != inputs(ROOT):
        raise ValueError('capture inputs changed')
    (output / 'observations.json').write_text(json.dumps(record) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('group', choices=SUITES)
    parser.add_argument('binary', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    capture(args.group, args.binary.resolve(), args.output.resolve())
