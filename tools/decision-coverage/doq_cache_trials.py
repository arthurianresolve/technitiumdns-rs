"""Isolate real tdnsd decisions in S05-FORWARD-005 and S05-CACHE-MAINTENANCE-001."""
import argparse
import asyncio
from contextlib import ExitStack
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import time
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools/perf'))
from profile_doq_cache import certificates, doq_peer
from profile_forwarding_tls import read_ready, sha256
from socket_trial import ADDRESSES, batch, channel, daemon, target, verify
from replay_resolver_service import hold, release, send
from compare_policy_lists import require
from replay_native_stale_referral import require_isolated_namespace


def run(cli, peer_binary, directory, case):
    raw = directory / (case + '.profraw')
    env = {'LLVM_PROFILE_FILE': str(raw)}
    if case.startswith('stream-'):
        from doq_stream_cases import run as stream_case
        return asyncio.run(stream_case(cli, directory, case, env))
    if case in ('missing-config', 'duplicate-flag'):
        flags = ['--forwarder-doq-reuse'] * (2 if case == 'duplicate-flag' else 1)
        result = subprocess.run([cli, '--dns-listen', '127.0.0.1:0', *flags],
                                capture_output=True, env=dict(os.environ, **env))
        require(result.returncode == 2 and not result.stdout and
                (b'usage:' in result.stderr.lower() if case == 'duplicate-flag' else
                 b'--forwarder-doq-reuse requires --forwarding-config' in result.stderr),
                'wrong CLI disposition')
        return dict(exit=2, ready=False)
    with ExitStack() as stack:
        upstream = stack.enter_context(channel())
        config = directory / 'route.json'
        flags = []
        steps = []
        if case.startswith('native-'):
            count, byte_limit, ttls, age = {
                'native-multivictim': (16, 3800, [60, 60, 1, 60], False),
                'native-fill': (2, 65536, [60, 60], False),
                'native-entry': (1, 65536, [60, 60], False),
                'native-byte': (2, 2048, [60, 60], False),
                'native-ordered': (2, 65536, [60, 60, 60], False),
                'native-short': (2, 65536, [60, 1, 60], False),
                'native-aged': (2, 65536, [60, 1, 60], True),
            }[case]
            config.write_text(json.dumps({'views': [{'clients': '127.0.0.0/8',
                                                     'default': target(upstream)}],
                                          'limits': {'entries': count, 'cache_bytes': byte_limit}}))
            flags = ['--resolver-config', config]
            steps = [(1, ttl, 1.1 if age and i == 2 else 0) for i, ttl in enumerate(ttls)]
        elif case.startswith('doq-'):
            peer_stack = stack.enter_context(ExitStack())
            # Reserve headroom on the peer when measuring the client's 16-slot eviction.
            peer_limit = 32 if case == 'doq-capacity' else 1 if case == 'doq-peer-cap' else 16
            peer_options = ['--dns-slots-per-peer', str(peer_limit)]
            flags, port = doq_peer(peer_stack, upstream, peer_binary, directory, config, *peer_options)
            if case != 'doq-default':
                flags.append('--forwarder-doq-reuse')
            steps = [(1, 60, 0), (1, 60, 0)]
            if case in ('doq-capacity', 'doq-peer-cap'):
                setup = json.loads(config.read_bytes())
                route = setup['groups'][0]['forwardings']
                setup['networkGroupMap'] = {f'127.0.0.{i}/32': f'g{i}' for i in range(1, 18)}
                setup['groups'] = [dict(name=f'g{i}', forwardings=route) for i in range(1, 18)]
                config.write_text(json.dumps(setup))
                hosts = range(1, 18) if case == 'doq-capacity' else (1, 2, 1, 2)
                steps = [(i, 60, 0) for i in hosts]
            if case == 'doq-single':
                steps.pop()
            if case == 'doq-expiry':
                steps[-1] = (1, 60, 60.2)
        with patch.dict(os.environ, env):
            process = stack.enter_context(daemon(cli, '--dns-listen', '127.0.0.1:0', *flags))
        listener = read_ready(process)
        outcomes = []
        for i, (host, ttl, pause) in enumerate(steps, 1):
            if (case, i) in [('doq-restart', 2), ('doq-peer-cap', 4)]:
                peer_stack.close()
                replacement = stack.enter_context(daemon(peer_binary, '--doq-listen', f'127.0.0.1:{port}',
                    '--tls-cert', directory / 'cert.pem', '--tls-key', directory / 'key.pem',
                    '--resolver-config', directory / 'peer.json', *peer_options))
                require(read_ready(replacement, b'DoQ')[1] == port, 'peer did not rebind')
            if pause:
                time.sleep(pause)
            with channel(f'127.0.0.{host}') as client:
                client.connect(listener)
                if case == 'native-multivictim' and i == 4:
                    name = '.'.join(['a' * 58] * 4)
                    wire = send(client, name, i)
                    release(upstream, hold(upstream, name, dnssec_ok=True), ADDRESSES['cold'], ttl)
                    verify(client.recv(4096), wire, 'cold')
                    outcomes.append([1, 1])
                    continue
                if case == 'doq-peer-cap' and i == 2:
                    wire = send(client, f'n{i}.forward.example.com', i)
                    response = client.recv(4096)
                    require(response[:2] == wire[:2] and response[2:4] == b'\x81\x82'
                            and response[4:10] == b'\x00\x01\x00\x00\x00\x00'
                            and response[12:len(wire) - 11] == wire[12:-11]
                            and not select.select([upstream], [], [], .1)[0],
                            f'peer at admission limit returned {response.hex()} for {wire.hex()}')
                    outcomes.append([1, 0])
                    continue
                result = batch(upstream, [client], i, ['cold'], 1, peer_ttl=ttl)
                outcomes.append([result['replies'], result['upstream']])
        return dict(exit=0, ready=True, matched_reply_and_peer_counts=outcomes)


CASES = ('missing-config', 'duplicate-flag', 'bare', 'doq-default', 'doq-single', 'doq-pooled',
         'doq-restart', 'doq-peer-cap', 'doq-capacity', 'doq-expiry',
         'native-fill', 'native-entry', 'native-byte', 'native-ordered', 'native-short', 'native-aged',
         'native-multivictim', 'stream-valid', 'stream-prewrite', 'stream-postwrite',
         'stream-short-prefix', 'stream-length', 'stream-short-dns', 'stream-wrong-id')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('instrumented', type=Path)
    parser.add_argument('peer', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    require_isolated_namespace()
    args.output.mkdir()
    certificates(args.output)
    results = {case: run(args.instrumented.resolve(), args.peer.resolve(), args.output.resolve(), case)
               for case in CASES}
    (args.output / 'trials.json').write_text(json.dumps(dict(binary_sha256=sha256(args.instrumented),
        peer_sha256=sha256(args.peer), cases=results), indent=2) + '\n')


if __name__ == '__main__':
    main()
