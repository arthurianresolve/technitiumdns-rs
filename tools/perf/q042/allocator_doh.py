"""S15-IO-001. Check persistent DoH/2 and DoH/3 warm reads across MI-074 builds."""

import argparse
import base64
import json
import os
from pathlib import Path
from statistics import median
import subprocess
import tempfile

from allocator_trial import ACTORS, PAIRS, order, require, sha, trial, verify_build
from check_warm_cache_transports import LOCAL, NAMES, Peer, certificate, question, read_ready, verify_answer

COUNT = 256


def exchange(version, endpoint, cert, folder):
    # Alternate positive and negative questions. First two requests prime the cache.
    cmd = ['curl', '-q', '--silent', '--show-error', '--fail-early', '--noproxy', '*',
           '--http2' if version == 2 else '--http3-only', '--cacert', str(cert),
           '--resolve', f'localhost:{endpoint[1]}:{LOCAL}', '--header', 'accept: application/dns-message',
           '--write-out', '%{http_version} %{http_code} %{num_connects} %{time_total}\\n']
    requests = []
    for i in range(COUNT + 2):
        name = NAMES[i % 2]
        wire = question(name, i + 1)
        encoded = base64.urlsafe_b64encode(wire).rstrip(b'=').decode()
        out = folder / f'{i}.wire'
        requests.append((name, wire, out))
        cmd.extend(['--output', str(out), f'https://localhost:{endpoint[1]}/dns-query?dns={encoded}'])
    lines = subprocess.check_output(cmd, text=True, timeout=30).splitlines()
    durations = []
    for i, ((name, wire, out), line) in enumerate(zip(requests, lines, strict=True)):
        protocol, status, connections, elapsed = line.split()
        require((protocol, status, connections) == (str(version), '200', str(int(i == 0))),
                f'wrong protocol, status or connection count at {i}: {line}')
        verify_answer(wire, out.read_bytes(), endpoint, endpoint, name)
        if i >= 2:
            durations.append(round(float(elapsed) * 1e6))
    require(min(durations) > 0, 'missing curl time')
    return durations


def run(binary, version, cert, key):
    peer = Peer(sha(binary), LOCAL)
    try:
        cmd = ['taskset', '-c', '3', binary, '--admin-listen', LOCAL + ':0', '--dns-listen', LOCAL + ':0',
               '--upstream-udp', f'{LOCAL}:{peer.socket.getsockname()[1]}', '--forwarder-cache-entries', '1000',
               '--tls-cert', cert, '--tls-key', key, f'--doh{version}-listen', LOCAL + ':0']
        with tempfile.TemporaryDirectory() as work, subprocess.Popen(cmd, cwd=work, stdout=subprocess.PIPE) as proc:
            try:
                endpoint = read_ready(proc, f'DoH{version}'.encode())
                times = exchange(version, endpoint, cert, Path(work))
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    raise
            require(proc.returncode == 0, 'daemon shutdown failed')
        require(peer.snapshot() == (dict.fromkeys(NAMES, 1), []), 'unexpected upstream traffic')
        return times
    finally:
        peer.close()


def summarize(rows):
    groups = {v: {a: [] for a in ACTORS} for v in (2, 3)}
    for row, key in zip(rows, schedule(), strict=True):
        require((row['pair'], row['version'], row['actor']) == key, 'wrong DoH schedule')
        times = row['transfer_us']
        require(len(times) == COUNT and all(type(t) is int and t > 0 for t in times), 'bad DoH timings')
        groups[row['version']][row['actor']].append(sum(times))
    return {v: {a: round(median(x / y for x, y in zip(group, actors['stock'], strict=True)), 5)
                for a, group in actors.items()} for v, actors in groups.items()}


def schedule():
    for pair in range(PAIRS):
        for version in ((3, 2) if pair % 2 else (2, 3)):
            for actor in order(0, pair):
                yield pair, version, actor


def capture(source, output):
    trial.require_loopback()
    require(os.sched_getaffinity(0) == {2, 3}, 'expected CPUs 2 and 3')
    os.sched_setaffinity(0, {2})
    build = json.loads((source / 'builds.json').read_bytes())
    verify_build(source, build)
    data = dict(case='S15-IO-001', target_credit=0, build=build, driver=sha(Path(__file__)),
                curl=subprocess.check_output(['curl', '-q', '--version'], text=True), rows=[])
    with tempfile.TemporaryDirectory() as work, output.open('x') as out:
        cert, key = certificate(Path(work))
        for pair, version, actor in schedule():
            times = run(source / actor, version, cert, key)
            data['rows'].append(dict(pair=pair, version=version, actor=actor, transfer_us=times))
        verify_build(source, build)
        data['paired_elapsed_ratios'] = summarize(data['rows'])
        json.dump(data, out)
        print(json.dumps(data['paired_elapsed_ratios']))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    capture(args.source.resolve(), args.output.resolve())
