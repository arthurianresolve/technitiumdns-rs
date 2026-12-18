#!/usr/bin/env python3
"""Replay pinned IPv6 stale-scope isolation through the Rust UDP listener."""

import json
from pathlib import Path
import select
import socket
import subprocess
import sys
import tempfile
import time

from compare_policy_lists import require
from replay_ecs_v6_covering import check_reply, fixture


STEM = 'resolver-ecs-v6-stale-covering'
EXPECTED = (('192.0.2.25', 64, 1, 1), ('192.0.2.99', 0, 90, 1))


def run(daemon_path):
    inputs, rows, provenance = fixture(STEM)
    require(len(rows) == 2 and inputs['wait_before_lookup_ms'] == 1500
            and inputs['steps'][1]['peer_delay_ms'] == 850,
            'IPv6 stale replay schedule differs')
    with tempfile.TemporaryDirectory() as folder, socket.socket(
            socket.AF_INET, socket.SOCK_DGRAM) as peer:
        policy = Path(folder) / 'policy.json'
        policy.write_text(json.dumps({
            'cache_directory': 'unused',
            'clients': ['2001:db8:1:100::/56'],
            'advanced': {'groups': [{'name': 'empty'}]},
        }))
        peer.bind(('127.0.0.11', 0))
        peer.settimeout(3)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as observer:
            observer.bind(('127.0.0.1', 0))
            observer.sendto(b'ecs-v6-stale-observer', peer.getsockname())
            marker, source = peer.recvfrom(4096)
            require(marker == b'ecs-v6-stale-observer'
                    and source == observer.getsockname(),
                    'IPv6 stale peer observer control failed')
        command = [daemon_path, '--admin-listen', '127.0.0.1:0',
                   '--dns-listen', '[::1]:0', '--upstream-udp',
                   f'127.0.0.11:{peer.getsockname()[1]}',
                   '--ecs-max-v6', '64', '--serve-stale-seconds', '20',
                   '--blocking-config', str(policy)]
        with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as proc:
            try:
                admin = proc.stdout.readline()
                listener = proc.stdout.readline()
                require(admin.startswith('admin listening on 127.0.0.1:')
                        and listener.startswith('DNS listening on [::1]:'),
                        'IPv6 stale daemon readiness differs')
                destination = ('::1', int(listener.rsplit(':', 1)[1]))
                observations = []
                for index, (step, original, expected) in enumerate(zip(
                        inputs['steps'], rows, EXPECTED, strict=True)):
                    answer, scope, ttl, peer_count = expected
                    require(step['id'] == original['id']
                            and original['peer_requests'] == peer_count,
                            'IPv6 stale original step or peer count differs')
                    if index:
                        time.sleep(inputs['wait_before_lookup_ms'] / 1000)
                        require(not select.select([peer], [], [], 0)[0],
                                'IPv6 stale daemon sent an unsolicited refresh')
                    query = bytes.fromhex(original['query_hex'])
                    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as client:
                        client.bind((step['client_bind'], 0))
                        client.settimeout(3)
                        client.connect(destination)
                        client.send(query)
                        ready, _, _ = select.select([peer, client], [], [], 2)
                        require(peer in ready and client not in ready,
                                'IPv6 stale daemon replied before controlled peer query')
                        outbound, requester = peer.recvfrom(4096)
                        require(original['peer'] is not None
                                and b'\0\0' + outbound[2:] ==
                                bytes.fromhex(original['peer']['query_hex']),
                                'IPv6 stale daemon peer packet differs')
                        if index:
                            require(not select.select([client], [], [], 0.85)[0],
                                    'IPv6 stale daemon served upper client before held peer')
                        upstream = bytes.fromhex(original['peer']['response_hex'])
                        peer.sendto(outbound[:2] + upstream[2:], requester)
                        wire = client.recv(4096)
                        reply = check_reply(wire, query, inputs, step, answer,
                                            scope, ttl, ttl)
                    require(not select.select([peer], [], [], 0.05)[0],
                            'IPv6 stale daemon made an extra peer request')
                    observation = {'step': step['id'], **reply,
                                   'peer_requests': 1}
                    if index:
                        observation['client_before_peer_reply'] = False
                    observations.append(observation)
            finally:
                if proc.poll() is None:
                    proc.terminate()
                try:
                    proc.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    raise
        require(proc.returncode == 0, 'IPv6 stale daemon shutdown failed')
    return {'variant': inputs['variant'], 'provenance': provenance,
            'wait_before_lookup_ms': inputs['wait_before_lookup_ms'],
            'held_peer_ms': inputs['steps'][1]['peer_delay_ms'],
            'observations': observations}


def validate_report(report):
    inputs, _, provenance = fixture(STEM)
    require(set(report) == {'variant', 'provenance', 'wait_before_lookup_ms',
                            'held_peer_ms', 'observations'}
            and report['variant'] == inputs['variant']
            and report['provenance'] == provenance
            and report['wait_before_lookup_ms'] == 1500
            and report['held_peer_ms'] == 850,
            'IPv6 stale daemon replay provenance differs')
    observations = report['observations']
    basic = {'step', 'answer', 'scope', 'source', 'ttl', 'peer_requests'}
    require(len(observations) == 2
            and set(observations[0]) == basic
            and set(observations[1]) == basic | {'client_before_peer_reply'}
            and observations[1]['client_before_peer_reply'] is False,
            'IPv6 stale daemon observation fields differ')
    for row, step, (answer, scope, ttl, peers) in zip(
            observations, inputs['steps'], EXPECTED, strict=True):
        require((row['step'], row['answer'], row['source'], row['scope'],
                 row['ttl'], row['peer_requests']) ==
                (step['id'], answer, step['source'], scope, ttl, peers),
                'IPv6 stale daemon reply or peer count differs')


def main():
    require(len(sys.argv) == 2, 'usage: replay_ecs_v6_stale_covering.py TDNSD')
    report = run(sys.argv[1])
    validate_report(report)
    print(json.dumps(report, sort_keys=True))


if __name__ == '__main__':
    main()
