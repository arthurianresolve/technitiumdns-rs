"""Capture unsigned Q027 trials on isolated stock and cache-observer daemons."""

import argparse
import gzip
import json
import os
from pathlib import Path
import re
import select
import signal
import subprocess
import time

from compare_policy_lists import require
from compare_resolver_stale import packets
from policy_report_wire import sections
from replay_native_stale_referral import require_isolated_namespace
from replay_resolver_service import ROOT, channel, hold, quiet, receive, release, send, target
from runtime_source import capture_runtime_source
from stale_ttl_cases import EVENTS, ROLES, native_budget, original, schedule, sha, sources


def counters(proc, reporting):
    proc.send_signal(signal.SIGUSR1)
    raw = b''
    end = time.monotonic() + 3
    marker = b'resource_unmeasured ' if reporting else b'event=upstream_exchange_attempts count='
    while marker not in raw or not raw.endswith(b'\n'):
        left = end - time.monotonic()
        require(left > 0 and len(raw) < 65536 and select.select([proc.stderr], [], [], left)[0],
                'resolver snapshot timed out')
        part = os.read(proc.stderr.fileno(), 8192)
        require(part, 'resolver snapshot interrupted')
        raw += part
    lines = raw.decode().splitlines()
    header = 'resolver_counters version=1 mode=native'
    require(lines.count(header) == 1, 'resolver header missing or repeated')
    start = lines.index(header) + 1
    counts = {}
    for key, line in zip(EVENTS, lines[start:start + len(EVENTS)], strict=True):
        match = re.fullmatch(f'event={key} count=([0-9]+)', line)
        require(match, 'unexpected resolver counter')
        counts[key] = int(match[1])
    require(sum(line.startswith('event=') for line in lines[start:]) == len(EVENTS),
            'extra resolver counter')
    if reporting:
        fields = native_budget(lines, quiescent=True)
        counts['budget'] = {key: int(fields[key]) for key in ('cache_entries', 'cache_reserved_bytes',
                                                             'failure_entries', 'validation_reuse_entries')}
        counts['budget']['version'] = int(fields['version'])
        if fields['version'] == '7':
            counts['budget'].update(
                failure_expiry_records=int(fields['failure_expiry_records']),
                failure_byte_limit=int(fields['failure_byte_limit']),
                failure_reserved_bytes=int(fields['failure_reserved_bytes']),
                failure_fifo_evictions=int(fields['failure_fifo_evictions']),
            )
    else:
        require(not any(line.startswith('native_resource_budget ') for line in lines),
                'resource report mode differs')
    return counts


def exercise(client, peer, spec, row, case, limits):
    name = spec['name']
    replies, events = {}, []
    start = time.monotonic_ns()

    def mark(event):
        events.append([event, time.monotonic_ns() - start])

    ids = {phase: row[phase]['id'] for phase in ('prime', 'first', 'next')}
    ids.update(before_retry=65100, recovery=65101, warm=65102)

    def ask(phase):
        mark(phase + '-send')
        return send(client, name, ids[phase])

    def read(phase, query):
        exchange = receive(client, query)
        mark(phase + '-reply')
        replies[phase] = packets(exchange, ids[phase], spec)

    query = ask('prime')
    request = hold(peer, name, dnssec_ok=True)
    mark('prime-peer')
    release(peer, request, spec['old_address'], spec['prime_ttl'], case['prime'], spec['negative_zone'])
    read('prime', query)
    time.sleep(spec['prime_ttl'] + 0.1)
    query = ask('first')
    request = hold(peer, name, dnssec_ok=True)
    mark('refresh-peer')
    if row['reply_before_release']:
        read('first', query)
    mark('release')
    released = time.monotonic()
    release(peer, request, spec['new_address'], spec['refresh_ttl'], case['refresh'], spec['negative_zone'], 2)
    if not row['reply_before_release']:
        read('first', query)
    quiet(peer, spec['quiet_window_ms'] / 1000)
    read('next', ask('next'))
    quiet(peer, spec['quiet_window_ms'] / 1000)
    if case['refresh'] == 'servfail' and limits.get('stale_reply_ttl') == 7:
        # Bracket the retry deadline independently of the advertised TTL.
        deadline = released + limits['stale_retry_secs']
        quiet(peer, max(0, deadline - 0.4 - time.monotonic()))
        read('before_retry', ask('before_retry'))
        quiet(peer, max(0, deadline + 0.2 - time.monotonic()))
        query = ask('recovery')
        request = hold(peer, name, dnssec_ok=True)
        mark('recovery-peer')
        release(peer, request, spec['new_address'], spec['refresh_ttl'])
        read('recovery', query)
        read('warm', ask('warm'))
        quiet(peer)
    quiet(client)
    return dict(replies=replies, events=events)


def trial(binary, profile, folder, spec, row):
    folder.mkdir()
    case, = [c for c in spec['scenarios'] if c['name'] == profile['scenario']]
    snapshots = folder / 'cache.jsonl'
    env = os.environ.copy()
    env.pop('TDNS_SYNTHETIC_CACHE_OBSERVATIONS', None)
    if profile['role'] == 'observer':
        env['TDNS_SYNTHETIC_CACHE_OBSERVATIONS'] = str(snapshots)
    control = 'probe.control.test'
    zone = dict(origin='control.test.', primary='ns.control.test.', serial=1,
                records=[dict(name=n + '.', type='A', value='192.0.2.77', ttl=60)
                         for n in ('ns.control.test', control)])
    (folder / 'authority.json').write_text(json.dumps(dict(generation=1, zones=[zone])))
    with channel() as peer, channel() as client:
        config = dict(views=[dict(clients='127.0.0.1/32', default=target(peer))], limits=profile['limits'])
        (folder / 'resolver.json').write_text(json.dumps(config))
        command = [binary, '--admin-listen', '127.0.0.1:0', '--dns-listen', '127.0.0.1:0',
                   '--resolver-config', 'resolver.json', '--authority-config', 'authority.json']
        if profile['resource_report']:
            command.append('--resource-report')
        with subprocess.Popen(command, cwd=folder, env=env, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, bufsize=0) as proc:
            try:
                for prefix in (b'admin listening on ', b'DNS listening on 127.0.0.1:'):
                    require(select.select([proc.stdout], [], [], 5)[0], 'daemon readiness timed out')
                    line = proc.stdout.readline()
                    require(line.startswith(prefix), 'daemon readiness differs')
                require(Path(f'/proc/{proc.pid}/exe').samefile(binary), 'wrong daemon')
                client.connect(('127.0.0.1', int(line.rsplit(b':', 1)[1])))
                query = send(client, control, 65500)
                wire = bytes.fromhex(receive(client, query)['response_hex'])
                answers, authority, additional = sections(wire, answer_owner=control)
                require(wire[2:4] == b'\x85\x80' and wire[12:len(query) - 11] == query[12:-11]
                        and answers == [(1, 60, bytes([192, 0, 2, 77]))] and not authority
                        and additional == [(41, 0, b'')], 'authority control differs')
                quiet(peer)
                initial = counters(proc, profile['resource_report'])
                result = exercise(client, peer, spec, row, case, profile['limits'])
                final = counters(proc, profile['resource_report'])
            finally:
                if proc.poll() is None:
                    proc.terminate()
                try:
                    proc.communicate(timeout=4)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    raise
        require(proc.returncode == 0, 'daemon shutdown failed')
    observations = [json.loads(line) for line in snapshots.read_text().splitlines()] if snapshots.exists() else []
    return dict(result, profile=profile, pid=proc.pid, exit_code=proc.returncode, authority_sha256=sha(wire),
                initial=initial, final=final, snapshots=observations)


def invalid_ttl(binary, folder):
    with channel() as peer:
        config = dict(views=[dict(clients='127.0.0.1/32', default=target(peer))], limits=dict(stale_reply_ttl=86401))
        path = folder / 'invalid.json'
        path.write_text(json.dumps(config))
        result = subprocess.run([binary, '--admin-listen', '127.0.0.1:0', '--dns-listen', '127.0.0.1:0',
                                 '--resolver-config', path], capture_output=True, timeout=5)
        require(result.returncode > 0 and b'listening on' not in result.stdout and
                b'invalid resolver capacity, lifetime or deadline' in result.stderr, 'invalid TTL accepted')
        quiet(peer)
        return dict(stale_reply_ttl=86401, exit_code=result.returncode, stderr_sha256=sha(result.stderr))


def capture(binaries, output):
    require_isolated_namespace()
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    runtime = capture_runtime_source(ROOT, commit)
    inputs = sources(commit, True)
    digests = {role: sha(path.read_bytes()) for role, path in binaries.items()}
    require(len(set(digests.values())) == 2, 'stock and observer executables must differ')
    spec, reference = original()
    rows = []
    output.mkdir(parents=True, exist_ok=False)
    invalid = {role: invalid_ttl(binary, output) for role, binary in binaries.items()}
    with (output / 'trials.jsonl').open('x') as log:
        for index, profile in enumerate(schedule(spec)):
            row = trial(binaries[profile['role']], profile, output / str(index), spec, reference[profile['scenario']])
            log.write(json.dumps(row) + '\n')
            log.flush()
            rows.append(row)
    require(inputs == sources(commit, True) and runtime == capture_runtime_source(ROOT, commit)
            and all(sha(path.read_bytes()) == digests[role] for role, path in binaries.items()),
            'capture input changed while running')
    report = dict(schema=1, source_commit=commit, runtime_source=runtime, sources=inputs, binaries=digests, invalid=invalid, rows=rows)
    data = json.dumps(report, sort_keys=True, separators=(',', ':')).encode()
    (output / 'report.json.gz').write_bytes(gzip.compress(data, mtime=0))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for role in ROLES:
        parser.add_argument('--' + role, type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    capture({role: getattr(args, role).resolve() for role in ROLES}, args.output.resolve())
