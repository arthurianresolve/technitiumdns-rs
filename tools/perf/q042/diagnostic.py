"""S15-IO-001. Run matched synthetic daemon trials on isolated Linux loopback."""

import argparse
from contextlib import contextmanager, ExitStack
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile

from overlay import ROOT, sha

sys.path.insert(0, str(ROOT / 'tools/perf'))
import record_environment
from profile_forwarding_tls import read_name, read_ready
from socket_trial import (ADDRESSES, NAMES, NEGATIVE_ZONE, batch, channel, query,
                          release, usage, verify, run as ingress_cases)
from compare_policy_lists import require
from replay_native_stale_referral import require_isolated_namespace

VARIANTS = ('control', 'queue', 'pool', 'workers', 'single', 'single-queue', 'shared', 'reuseport', 'batch', 'batch-queue')
PAIRS = 5
ROUNDS = 16
SCOPES = {'warm': ['warm'] * 8, 'negative': ['negative'] * 8, 'cold': ['cold'] * 8,
          'mixed': ['warm', 'negative', 'warm', 'cold'] * 2}


@contextmanager
def process(actor, binary, folder, upstream, outer, profile="forward"):
    """Start a fresh empty cache for every actor, with no external DNS access."""
    if actor == 'technitium':
        cmd = [binary, outer, ROOT / 'evidence/s00/current/rebuild.json', '54058',
               str(upstream.getsockname()[1]), profile]
    else:
        cmd = [binary, '--admin-listen', '127.0.0.1:0', '--dns-listen', '127.0.0.1:54058',
               '--upstream-udp', f'127.0.0.1:{upstream.getsockname()[1]}',
               '--forwarder-cache-entries', '100000']
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, cwd=folder) as child:
        try:
            address = read_ready(child)
            require(address == ('127.0.0.1', 54058), 'wrong daemon endpoint')
            yield child, address
        finally:
            try:
                if child.poll() is None:
                    if actor == 'technitium':
                        child.stdin.write(b'stop\n')
                        child.stdin.flush()
                    else:
                        child.terminate()
                child.wait(timeout=5)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()
        require(child.returncode == 0, f'{actor} shutdown failed')


def prime(peer, client, kind, ident):
    name = NAMES[kind]
    wire = query(ident, name, 1, 0x100)
    client.send(wire)
    request, remote = peer.recvfrom(4096)
    owner, end = read_name(request, 12)
    require(remote[0] == '127.0.0.1' and owner == name
            and request[end:end+4] == b'\x00\x01\x00\x01', 'unexpected prime')
    release(peer, (request[:2], request[12:end+4], remote), ADDRESSES['warm'], 60,
            kind='positive' if kind == 'warm' else 'nxdomain', zone=NEGATIVE_ZONE)
    verify(client.recv(4096), wire, kind)


def compare(actor, binary, outer):
    with ExitStack() as stack:
        folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        peer = stack.enter_context(channel())
        child, address = stack.enter_context(process(actor, binary, folder, peer, outer))
        clients = [stack.enter_context(channel(f'127.0.0.{i}')) for i in range(1, 9)]
        for client in clients:
            client.connect(address)
        prime(peer, clients[0], 'warm', 1)
        prime(peer, clients[0], 'negative', 2)
        results = {}
        first = 3
        for phase, kinds in SCOPES.items():
            before = usage(child.pid)
            rows = []
            for _ in range(ROUNDS):
                rows.append(batch(peer, clients, first, kinds, len(kinds)))
                first += len(kinds)
            after = usage(child.pid)
            results[phase] = dict(batches=rows, cpu_ticks=after['cpu_ticks'] - before['cpu_ticks'],
                                  peak_kib=after['peak_kib'])
        require(not select.select([peer, *clients], [], [], 0.05)[0], 'late or duplicate work')
        return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('outer_namespace')
    parser.add_argument('output', type=Path)
    parser.add_argument('--stock', type=Path, required=True)
    parser.add_argument('--original', type=Path)
    parser.add_argument('--experiment', type=Path)
    args = parser.parse_args()
    os.environ['TDNS_STALE_PARENT_NETNS'] = args.outer_namespace
    require_isolated_namespace()
    require(args.original or args.experiment, 'select a comparison')
    require(not {'Q042_VARIANT', 'Q042_RECORD'}.intersection(os.environ), 'unexpected experimental mode')
    args.output.mkdir()
    binaries = {'stock': args.stock.resolve(strict=True)}
    if args.original:
        binaries['technitium'] = args.original.resolve(strict=True)
    if args.experiment:
        binaries['experiment'] = args.experiment.resolve(strict=True)
        overlay = json.loads((binaries['experiment'].parents[2] / 'overlay.json').read_bytes())
        require(overlay['binary'] == sha(binaries['experiment'])
                and overlay['patcher'] == sha(Path(__file__).with_name('overlay.py'))
                and overlay['lock'] == sha(ROOT / 'Cargo.lock')
                and overlay['sources']['crates/tdns-transport/src/receiver.rs'] ==
                sha(Path(__file__).with_name('receiver.rs')), 'overlay identity differs')
    identity = {k: sha(v) for k, v in binaries.items()}
    commands = ['cargo +1.99.1 build --release --locked --offline -p tdnsd -p tdns-cache']
    if args.experiment:
        commands.append('python3 -B tools/perf/q042/overlay.py <new-directory>')
    if args.original:
        commands.append('bash tools/perf/q042/build_reference.sh')
    environment = record_environment.collect(binaries.items(), scope='shared-host-loopback-diagnostic',
                                             profile='release', build_commands=commands,
                                             rustflags=os.environ.get('RUSTFLAGS', ''))
    (args.output / 'environment.json').write_text(json.dumps(environment, indent=2) + '\n')
    manifest = dict(schema=1, scope='shared-host-loopback-diagnostic', target_credit=0,
                    commit=environment['source']['commit'], environment_id=environment['environment_id'],
                    binaries=identity, harness=sha(Path(__file__)), ticks_per_second=os.sysconf('SC_CLK_TCK'),
                    cpu_affinity=sorted(os.sched_getaffinity(0)), rounds=ROUNDS, pairs=PAIRS)
    if args.experiment:
        manifest['overlay'] = overlay
    if args.original:
        manifest['original_dll'] = sha(binaries['technitium'].with_suffix('.dll'))
    (args.output / 'manifest.json').write_text(json.dumps(manifest, indent=2))
    with (args.output / 'raw.jsonl').open('x') as raw:
        def save(index, actor, result):
            raw.write(json.dumps(dict(index=index, actor=actor, result=result)) + '\n')
            raw.flush()
            print(index, actor, flush=True)

        if args.original:
            actors = ['technitium', 'stock']
            for index in range(PAIRS):
                for actor in actors:
                    save(index, actor, compare(actor, binaries[actor], args.outer_namespace))
                actors.reverse()
        if args.experiment:
            for index in range(PAIRS):
                order = VARIANTS[index:] + VARIANTS[:index]
                for actor in (order if index % 2 == 0 else reversed(order)):
                    os.environ['Q042_VARIANT'] = actor
                    with tempfile.TemporaryDirectory() as work:
                        path = Path(work) / 'receiver'
                        os.environ['Q042_RECORD'] = str(path)
                        result = ingress_cases(binaries['experiment'], Path(work))
                        mode, rx, tx, count = path.read_text().split()
                        require(mode == actor, 'wrong receiver')
                        result['socket'] = dict(receive=int(rx), send=int(tx), receivers=int(count))
                        save(index, actor, result)
    require(identity == {k: sha(v) for k, v in binaries.items()}, 'binary changed during trial')
    (args.output / 'complete.json').write_text(json.dumps(dict(raw=sha(args.output / 'raw.jsonl'),
                                                             manifest=sha(args.output / 'manifest.json'))))


if __name__ == '__main__':
    main()
