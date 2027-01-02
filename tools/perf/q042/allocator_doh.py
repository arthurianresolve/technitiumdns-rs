"""S15-IO-001. Check persistent DoH/2 and DoH/3 warm reads across MI-074 builds."""

import argparse
import base64
from datetime import datetime, timezone
import json
import os
from pathlib import Path
from statistics import median
import subprocess
import tempfile

import allocator_trial as allocator
from allocator_trial import ACTORS, PAIRS, order, require, sha, trial, verify_build
from check_warm_cache_transports import LOCAL, NAMES, Peer, certificate, question, read_ready, verify_answer

COUNT = 256
PERF = Path(__file__).resolve().parents[1]
Q042 = Path(__file__).resolve().parent


def drivers():
    """Bind every local module that builds, runs, or validates this campaign."""
    paths = {
        'allocator_doh.py': Path(__file__),
        'allocator_trial.py': Path(allocator.__file__),
        'q042_builds.py': Path(allocator.builds.__file__),
        'burst_trial.py': Q042 / 'burst_trial.py',
        'idle_trial.py': Q042 / 'idle_trial.py',
        'turn_trial.py': Path(trial.__file__),
        'record_environment.py': PERF / 'record_environment.py',
        'check_warm_cache_transports.py': PERF / 'check_warm_cache_transports.py',
        'check_warm_cache.py': PERF / 'check_warm_cache.py',
        'profile_forwarding_tls.py': PERF / 'profile_forwarding_tls.py',
    }
    return {name: sha(path) for name, path in paths.items()}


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
        upstream_queries, upstream_errors = peer.snapshot()
        require((upstream_queries, upstream_errors) == (dict.fromkeys(NAMES, 1), []),
                'unexpected upstream traffic')
        return dict(transfer_us=times, verified_replies=len(times),
                    upstream_queries=upstream_queries, upstream_errors=upstream_errors)
    finally:
        peer.close()


def summarize(rows):
    groups = {v: {a: [] for a in ACTORS} for v in (2, 3)}
    for row, key in zip(rows, schedule(), strict=True):
        require((row['pair'], row['version'], row['actor']) == key, 'wrong DoH schedule')
        times = row['transfer_us']
        require(len(times) == COUNT and all(type(t) is int and t > 0 for t in times), 'bad DoH timings')
        groups[row['version']][row['actor']].append(sum(times))
    return {str(v): {a: round(median(x / y for x, y in zip(group, actors['stock'], strict=True)), 5)
                     for a, group in actors.items()} for v, actors in groups.items()}


def schedule():
    for pair in range(PAIRS):
        for version in ((3, 2) if pair % 2 else (2, 3)):
            for actor in order(0, pair):
                yield pair, version, actor


def validate(data, source):
    """Recheck a saved DoH campaign against its exact build and driver."""
    require(isinstance(data, dict), 'DoH report is not an object')
    require(type(data.get('schema')) is int and data['schema'] == 1
            and data.get('case') == 'S15-IO-001'
            and type(data.get('target_credit')) is int and data['target_credit'] == 0,
            'DoH report identity changed')
    require(data.get('drivers') == drivers(), 'DoH driver set changed')
    require(isinstance(data.get('curl'), str) and data['curl'].startswith('curl '),
            'curl identity is missing')
    host = data.get('host')
    require(isinstance(host, dict) and host.get('process_affinity') == [2]
            and data.get('daemon_cpu') == 3 and data.get('generator_cpu') == 2,
            'DoH host or CPU assignment changed')
    try:
        started = datetime.fromisoformat(data['started_at_utc'])
        finished = datetime.fromisoformat(data['finished_at_utc'])
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError('DoH capture timestamps are invalid') from error
    require(started.tzinfo is not None and finished.tzinfo is not None
            and started.utcoffset() == timezone.utc.utcoffset(started)
            and finished.utcoffset() == timezone.utc.utcoffset(finished)
            and started <= finished,
            'DoH capture timestamps are unordered or lack a timezone')
    require(isinstance(data.get('build'), dict), 'DoH build identity is missing')
    verify_build(source, data['build'])
    rows = data.get('rows')
    require(isinstance(rows, list) and len(rows) == PAIRS * 2 * len(ACTORS),
            'DoH row inventory differs')
    for row, key in zip(rows, schedule(), strict=True):
        require(isinstance(row, dict), 'DoH row is not an object')
        require((row.get('pair'), row.get('version'), row.get('actor')) == key,
                'wrong DoH schedule')
        require(row.get('verified_replies') == COUNT
                and row.get('upstream_queries') == dict.fromkeys(NAMES, 1)
                and row.get('upstream_errors') == [],
                f"DoH correctness or peer accounting changed: {row.get('actor')}")
    ratios = summarize(rows)
    require(data.get('paired_elapsed_ratios') == ratios, 'DoH summary differs from retained samples')
    return ratios


def require_private_output(output):
    """Keep machine-specific DoH captures under the ignored evidence directory."""
    private_root = (Path(allocator.builds.ROOT) / '.reference').resolve()
    require(output.resolve().is_relative_to(private_root),
            'DoH captures must stay under the ignored .reference directory')


def publish(output, data):
    """Write a complete report atomically without replacing a prior capture."""
    output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(not output.exists(), f'refusing to overwrite existing DoH report: {output}')
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=output.parent,
                                         prefix=f'.{output.name}.', suffix='.tmp',
                                         delete=False) as stream:
            temporary = Path(stream.name)
            os.fchmod(stream.fileno(), 0o600)
            json.dump(data, stream, indent=2)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, output)
        directory = os.open(output.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def capture(source, output):
    trial.require_loopback()
    require(os.sched_getaffinity(0) == {2, 3}, 'expected CPUs 2 and 3')
    require(not any(key.startswith(('MIMALLOC_', 'MALLOC_', 'GLIBC_TUNABLES', 'LD_PRELOAD', 'Q042_'))
                    for key in os.environ), 'unexpected allocator or driver setting')
    require_private_output(output)
    require(not output.exists(), f'refusing to overwrite existing DoH report: {output}')
    os.sched_setaffinity(0, {2})
    build = json.loads((source / 'builds.json').read_bytes())
    verify_build(source, build)
    data = dict(schema=1, case='S15-IO-001', target_credit=0, build=build,
                drivers=drivers(),
                curl=subprocess.check_output(['curl', '-q', '--version'], text=True),
                host=trial.record_environment.host_environment(), daemon_cpu=3, generator_cpu=2,
                started_at_utc=datetime.now(timezone.utc).isoformat(timespec='seconds'), rows=[])
    with tempfile.TemporaryDirectory() as work:
        cert, key = certificate(Path(work))
        for pair, version, actor in schedule():
            observation = run(source / actor, version, cert, key)
            data['rows'].append(dict(pair=pair, version=version, actor=actor, **observation))
        verify_build(source, build)
        data['paired_elapsed_ratios'] = summarize(data['rows'])
        data['finished_at_utc'] = datetime.now(timezone.utc).isoformat(timespec='seconds')
        validate(data, source)
        publish(output, data)
        print(json.dumps(data['paired_elapsed_ratios']))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--check', action='store_true',
                        help='revalidate an existing report without starting daemons')
    args = parser.parse_args(argv)
    source = args.source.resolve()
    output = args.output.resolve()
    if args.check:
        data = json.loads(output.read_bytes())
        print(json.dumps(validate(data, source), indent=2, sort_keys=True))
    else:
        capture(source, output)


if __name__ == '__main__':
    main()
