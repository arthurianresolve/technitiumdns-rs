"""Compare foreground progress with held background work in isolated daemons."""

import argparse
import contextlib
import gzip
import json
import os
from pathlib import Path
import resource
import select
import signal
import socket
import subprocess
import time

from background_cases import CONTROL, NAMES, NEW, OLD, ROOT, profiles, sha, sources
from compare_policy_lists import require
from compare_resolver_stale import packets
from policy_report_wire import sections
from replay_native_stale_referral import require_isolated_namespace
from replay_resolver_service import channel, hold, receive, release, send, target
from runtime_source import capture_runtime_source
from stale_ttl_cases import EVENTS, original


def build(private, output):
    dotnet = private / 'dotnet/dotnet'
    os.environ.update(DOTNET_ROOT=str(dotnet.parent), DOTNET_CLI_HOME=str(private / 'cli'),
                      NUGET_PACKAGES=str(private / 'packages'), DOTNET_CLI_TELEMETRY_OPTOUT='1',
                      DOTNET_NOLOGO='1', DOTNET_GENERATE_ASPNET_CERTIFICATE='false')
    require(subprocess.check_output([dotnet, '--version'], text=True).strip() == '10.0.405', 'SDK differs')
    for repo, expected in [('DnsServer', '9c16176002f17d88a255180d2668169411dc39e7'),
                           ('TechnitiumLibrary', 'e977ca5c56e0eda080b17fcd6eb4291c108be7db')]:
        require(subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=private / repo,
                                        text=True).strip() == expected, 'reference revision differs')
    src = output / 'src'
    src.mkdir()
    for name in ('ResolverReply/ResolverReply.csproj', 'ResolverBackground.cs'):
        (src / Path(name).name).write_bytes((ROOT / 'tools/reference' / name).read_bytes())
    with (output / 'build.log').open('wb') as log:
        subprocess.run([dotnet, 'build', 'ResolverReply.csproj', '-c', 'Release', '-p:RestoreLockedMode=true',
                        '-p:Deterministic=true', '-p:EnableSourceLink=false', f'-p:PathMap={src}=/_/project',
                        f'-p:ReferenceBin={private}/DnsServer/DnsServerCore/bin/Release',
                        '-o', output / 'bin', '--disable-build-servers'], cwd=src, stdout=log,
                       stderr=subprocess.STDOUT, check=True, timeout=120)
    require(not (output / 'bin/Microsoft.Bcl.Cryptography.dll').exists(), 'excluded dependency copied')
    original()
    provenance = json.loads((ROOT / 'evidence/s05/resolver-stale-reference.json').read_bytes())['provenance']
    assemblies = output / 'assemblies.json'
    assemblies.write_text(json.dumps(provenance['assemblies']))
    return dotnet, output / 'bin/ResolverReply.dll', assemblies


def line(proc):
    require(select.select([proc.stdout], [], [], 6)[0], 'daemon observation timed out')
    data = proc.stdout.readline()
    require(data, 'daemon ended before observation')
    return data


def snapshot(proc, is_original):
    if is_original:
        proc.stdin.write(b'snapshot\n')
        return json.loads(line(proc))
    proc.send_signal(signal.SIGUSR1)
    raw = b''
    end = time.monotonic() + 3
    while b'resource_unmeasured ' not in raw or not raw.endswith(b'\n'):
        left = end - time.monotonic()
        require(left > 0 and len(raw) < 65536 and select.select([proc.stderr], [], [], left)[0],
                'background counters timed out')
        part = os.read(proc.stderr.fileno(), 8192)
        require(part, 'missing daemon counters')
        raw += part
    lines = raw.decode().splitlines()
    start = lines.index('resolver_counters version=1 mode=native') + 1
    events = [entry for entry in lines[start:] if entry.startswith('event=')]
    counts = {}
    for key, entry in zip(EVENTS, events, strict=True):
        prefix = f'event={key} count='
        require(entry.startswith(prefix) and entry[len(prefix):].isdigit(), 'counter schema differs')
        counts[key] = int(entry[len(prefix):])
    ingress, = [l for l in lines if l.startswith('resource_budget ')]
    slots = int(dict(v.split('=', 1) for v in ingress.split()[1:])['ingress_slots_per_peer'])
    budget, = [l for l in lines if l.startswith('native_resource_budget ')]
    fields = dict(v.split('=', 1) for v in budget.split()[1:])
    require(fields['version'] == '3' and fields['quiescent'] in ('true', 'false'), 'budget schema differs')
    keys = ('worker_limit', 'workers_in_use', 'foreground_queue_allowance', 'worker_acquisition_waiters',
            'flights', 'waiter_limit', 'waiters_in_use', 'background_limit', 'background_in_use',
            'prefetch_limit', 'prefetch_in_use', 'refresh_limit', 'refresh_in_use', 'cache_entries',
            'failure_entries', 'validation_reuse_entries')
    if any(fields[k] == 'unavailable' for k in keys):
        return None  # The daemon samples under try_lock. Never substitute zero.
    return dict(counts=counts, ingress_slots_per_peer=slots, quiescent=fields['quiescent'] == 'true', **{k: int(fields[k]) for k in keys})


@contextlib.contextmanager
def host(folder, profile, peer, stock, runner):
    folder.mkdir()
    dotnet, driver, assemblies = runner
    env = os.environ.copy()
    env.pop('TDNS_SYNTHETIC_CACHE_OBSERVATIONS', None)
    is_original = profile['mode'] == 'original'
    if is_original:
        cmd = ['taskset', '-c', str(min(os.sched_getaffinity(0))), dotnet, driver,
               env['TDNS_STALE_PARENT_NETNS'], str(peer.getsockname()[1]), assemblies]
    else:
        config = dict(views=[dict(clients='127.0.0.1/32', default=target(peer))], limits=profile['limits'])
        zone = dict(origin='control.test.', primary='ns.control.test.', serial=1,
                    records=[dict(name=n + '.', type='A', value='192.0.2.77', ttl=60)
                             for n in ('ns.control.test', CONTROL)])
        (folder / 'resolver.json').write_text(json.dumps(config))
        (folder / 'authority.json').write_text(json.dumps(dict(generation=1, zones=[zone])))
        cmd = [stock, '--admin-listen', '127.0.0.1:0', '--dns-listen', '127.0.0.1:0',
               '--resolver-config', 'resolver.json', '--authority-config', 'authority.json', '--resource-report']
        if profile.get('burst') == 32:
            cmd.extend(['--dns-slots-per-peer', '64'])
    with subprocess.Popen(cmd, cwd=folder, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, bufsize=0) as proc:
        try:
            if is_original:
                identity = json.loads(line(proc))
                require(identity['pid'] == proc.pid, 'original PID differs')
                port = 54058
            else:
                require(line(proc).startswith(b'admin listening on '), 'no admin readiness')
                ready = line(proc)
                require(ready.startswith(b'DNS listening on 127.0.0.1:'), 'no DNS readiness')
                port = int(ready.rsplit(b':', 1)[1])
                identity = dict(pid=proc.pid)
            require(Path(f'/proc/{proc.pid}/exe').samefile(dotnet if is_original else stock), 'wrong image')
            yield proc, identity, ('127.0.0.1', port)
        finally:
            if proc.poll() is None:
                if is_original:
                    proc.stdin.write(b'stop\n')
                else:
                    proc.terminate()
            try:
                _, errors = proc.communicate(timeout=6)
            except subprocess.TimeoutExpired:
                proc.kill()
                raise
            (folder / 'stderr.log').write_bytes(errors)
    require(proc.returncode == 0, 'daemon failed to stop cleanly')


class Trial:
    def __init__(self, proc, peer, endpoint, clients, reference):
        self.proc, self.peer, self.endpoint = proc, peer, endpoint
        self.clients, self.reference = clients, reference
        self.pending, self.held = {}, {}
        self.events = []
        self.start = time.monotonic_ns()

    def record(self, action, key, value=None):
        self.events.append([time.monotonic_ns() - self.start, action, key, value])

    def ask(self, key, name, tcp=False):
        require(key not in self.pending, 'duplicate client')
        client = self.clients.enter_context(socket.create_connection(self.endpoint, timeout=4) if tcp else channel())
        if not tcp:
            client.connect(self.endpoint)
        ident = 32000 + len(self.events)
        self.pending[key] = client, send(client, name, ident), name, ident
        self.record('tcp' if tcp else 'udp', key, name)

    def read(self, key):
        client, query, name, ident = self.pending.pop(key)
        data = receive(client, query)
        if name == CONTROL:
            wire = bytes.fromhex(data['response_hex'])
            answers, authority, additional = sections(wire, answer_owner=CONTROL)
            require(wire[2:4] == b'\x85\x80' and wire[12:len(query)-11] == query[12:-11]
                    and answers == [(1, 60, bytes([192, 0, 2, 77]))] and not authority
                    and additional == [(41, 0, b'')], 'local authority differs')
            value = sha(wire)
        else:
            value = packets(data, ident, dict(name=name, udp_limit=1232, negative_zone='capacity.example.com'))
        self.record('reply', key, value)

    def hold(self, name):
        require(name not in self.held, 'duplicate peer')
        self.held[name] = hold(self.peer, NAMES[name], dnssec_ok=not self.reference)
        self.record('peer', name, dict(do=not self.reference))

    def release(self, name, address=NEW, ttl=60):
        release(self.peer, self.held.pop(name), address, ttl)
        self.record('release', name, [address, ttl])

    def sample(self, key, flights, queued, waiters=0, **minimum):
        deadline = time.monotonic() + 1
        while True:
            data = snapshot(self.proc, self.reference)
            if data and data['flights'] == flights:
                if self.reference:
                    ready = data['queued'] == queued
                else:
                    ready = (data['worker_acquisition_waiters'] == queued and data['waiters_in_use'] == waiters
                             and data['quiescent'] == (flights == 0)
                             and all(data['counts'][k] >= v for k, v in minimum.items()))
                if ready:
                    self.record('state', key, data)
                    return
            require(time.monotonic() < deadline, f'missing state {key}: {data}')
            time.sleep(.005)

    def silence(self, keys, duration=.05):
        sockets = [self.peer, *(self.pending[k][0] for k in keys)]
        self.record('quiet', keys)
        require(not select.select(sockets, [], [], duration)[0], 'unexpected peer or client work')
        self.record('silent', keys)

    def prime(self, name, ttl):
        key = 'prime-' + name
        self.ask(key, NAMES[name])
        self.hold(name)
        self.release(name, OLD, ttl)
        self.read(key)

    def control(self):
        self.ask('local', CONTROL)
        self.read('local')


def single(t, profile):
    name = profile['kind']
    held = profile['mode'] in ('original', 'default')
    t.prime(name, 1 if name == 'refresh' else 20)
    if name == 'refresh':
        time.sleep(1.1)
    t.ask('trigger', NAMES[name])
    if held:
        t.hold(name)
    t.read('trigger')
    t.ask('miss', NAMES['interactive'])
    if held:
        t.sample('busy', 2, 1, 1)
        t.control()
        t.silence(['miss'], .1)
        t.release(name)
        t.hold('interactive')
    else:
        t.hold('interactive')
        t.sample('busy', 1, 0, 1)
        t.control()
        t.silence(['miss'], .1)
    t.release('interactive')
    t.read('miss')
    t.sample('drained', 0, 0)
    t.ask('warm', NAMES['interactive'])
    t.read('warm')
    t.ask('retained', NAMES[name])
    t.read('retained')
    t.silence([])
    t.sample('final', 0, 0)


def mixed(t, burst):
    for name in ('refresh', 'expired'):
        t.prime(name, 1)
    time.sleep(1.1)
    for name in ('prefetch', 'spare'):
        t.prime(name, 20)
    for name in ('prefetch', 'refresh', 'spare', 'expired'):
        t.ask(name, NAMES[name])
        if name in ('prefetch', 'refresh'):
            t.hold(name)
        t.read(name)
    t.sample('background', 2, 0)
    t.ask('lead', NAMES['interactive'])
    t.hold('interactive')
    t.ask('joined', NAMES['interactive'], tcp=True)
    t.ask('queued', NAMES['queued'])
    t.sample('capacity', 4, 1, 3, shared_lookups=1)
    # At full flight capacity leave a waiter available for a same-key join.
    drops = ['drop-' + str(i) for i in range(32)]
    for offset in range(0, len(drops), burst):
        for key in drops[offset:offset + burst]:
            t.ask(key, key + '.capacity.example.com')
        t.sample(f'queue-{offset + burst}', 4, 1, 3, worker_queue_full=offset + burst)
    # A same-key stale caller can still join the held refresh. Its wait
    # expires before the owner publishes and must return the old generation.
    t.ask('stale-join', NAMES['refresh'])
    t.read('stale-join')
    t.sample('stale-returned', 4, 1, 3, shared_lookups=2)
    t.ask('second', NAMES['interactive'])
    t.sample('joined-full', 4, 1, 4, shared_lookups=3)
    extra = ['excess-' + str(i) for i in range(16)]
    for offset in range(0, len(extra), burst):
        batch = extra[offset:offset + burst]
        for key in batch:
            t.ask(key, NAMES['interactive'])
        total = offset + len(batch)
        t.sample(f'waiters-{total}', 4, 1, 4, waiter_limit=total)
    t.control()
    t.silence(list(t.pending))
    t.release('interactive')
    for key in ('lead', 'joined', 'second'):
        t.read(key)
    t.hold('queued')
    t.release('queued')
    t.read('queued')
    t.sample('progress', 2, 0)
    # The previously dropped name now gets a worker while both background
    # exchanges remain held. No released background seat can mask starvation.
    t.ask('retry', NAMES['drop-0'])
    t.hold('drop-0')
    t.release('drop-0')
    t.read('retry')
    t.silence(drops + extra)
    for name in ('refresh', 'prefetch'):
        t.release(name)
    t.sample('drained', 0, 0)
    for name in ('refresh', 'prefetch', 'interactive', 'queued'):
        key = 'warm-' + name
        t.ask(key, NAMES[name])
        t.read(key)
    t.silence(drops + extra)
    t.sample('final', 0, 0)


def capture(private, stock, output):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    require_isolated_namespace()
    output.mkdir(parents=True, exist_ok=False)
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    inputs = sources(commit, True)
    runtime = capture_runtime_source(ROOT, commit)
    runner = build(private, output)
    binaries = {'stock': stock, 'driver': runner[1]}
    digests = {role: sha(path.read_bytes()) for role, path in binaries.items()}
    rows = []
    cases = list(profiles())
    with (output / 'trials.jsonl').open('x') as log:
        for index, profile in enumerate(cases + cases[::-1]):
            folder = output / str(index)
            reference = profile['mode'] == 'original'
            with channel('127.0.0.12') as peer, host(folder, profile, peer, stock, runner) as server, \
                    contextlib.ExitStack() as stack:
                proc, identity, addr = server
                trial = Trial(proc, peer, addr, stack, reference)
                if profile['kind'] == 'mixed':
                    mixed(trial, profile['burst'])
                else:
                    single(trial, profile)
            row = dict(identity=identity, profile=profile, events=trial.events, exit_code=proc.returncode)
            log.write(json.dumps(row) + '\n')
            log.flush()
            rows.append(row)
            print(index, profile['kind'], profile['mode'], 'completed', flush=True)
    require(inputs == sources(commit, True) and runtime == capture_runtime_source(ROOT, commit)
            and all(sha(path.read_bytes()) == digests[role] for role, path in binaries.items()),
            'background inputs changed during capture')
    report = dict(schema=1, source_commit=commit, runtime_source=runtime, sources=inputs, binaries=digests, rows=rows)
    data = json.dumps(report, sort_keys=True, separators=(',', ':')).encode()
    (output / 'report.json.gz').write_bytes(gzip.compress(data, mtime=0))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--private', type=Path, required=True)
    parser.add_argument('--stock', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    capture(args.private.resolve(), args.stock.resolve(), args.output.resolve())
