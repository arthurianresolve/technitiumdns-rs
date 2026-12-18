#!/usr/bin/env python3
"""Replay pinned IPv6 covered-client packets through the Rust daemon."""

import hashlib
import ipaddress
import json
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
import tempfile

from compare_policy_lists import require
from compare_resolver_ecs_wire import ecs_option, question_wire
from policy_report_wire import record_sections


ROOT = Path(__file__).resolve().parents[2]
CASES = (
    ('resolver-ecs-v6-covering-client', (
        ('192.0.2.25', 64, 1),
        ('192.0.2.24', 56, 1),
        ('192.0.2.25', 64, 0),
    )),
    ('resolver-ecs-v6-covering-lower', (
        ('192.0.2.25', 64, 1),
        ('192.0.2.25', 64, 0),
    )),
)


def fixture(stem):
    folder = ROOT / 'evidence/s05'
    inputs_bytes = (folder / f'{stem}-inputs.json').read_bytes()
    inputs = json.loads(inputs_bytes)
    reference_bytes = (folder / f'{stem}-reference.json').read_bytes()
    reference = json.loads(reference_bytes)
    require(hashlib.sha256(inputs_bytes).hexdigest() == reference['input_sha256']
            and inputs['case'] == reference['trial']['case'] == 'S05-ECS-001'
            and inputs['max_source'] == 64
            and len(inputs['steps']) == len(reference['trial']['rows']),
            'IPv6 covered-client fixture provenance differs')
    return inputs, reference['trial']['rows'], {
        'input_sha256': hashlib.sha256(inputs_bytes).hexdigest(),
        'reference_sha256': hashlib.sha256(reference_bytes).hexdigest(),
    }


def check_reply(wire, query, inputs, step, answer, scope, ttl_min=119, ttl_max=120):
    name = inputs['name']
    question = question_wire(name)
    require(len(wire) >= 12 + len(question)
            and struct.unpack_from('!6H', wire) == (
                struct.unpack_from('!H', query)[0], 0x8180, 1, 1, 0, 1)
            and wire[12:12 + len(question)] == question,
            'IPv6 daemon reply header or question differs')
    answers, authorities, additional = record_sections(wire)
    require(len(answers) == 1 and not authorities and len(additional) == 1
            and answers[0].owner == name and answers[0].kind == 1
            and answers[0].dns_class == 1
            and answers[0].data == ipaddress.ip_address(answer).packed
            and ttl_min <= answers[0].ttl <= ttl_max,
            'IPv6 daemon A answer or TTL differs')
    opt = additional[0]
    expected_ecs = ecs_option(ipaddress.ip_address(step['address']),
                              step['source'], scope)
    require(opt.owner == '' and opt.kind == 41
            and opt.dns_class == inputs['udp_limit'] and opt.ttl == 0
            and opt.data == expected_ecs,
            'IPv6 daemon public ECS source or scope differs')
    return {'answer': str(ipaddress.ip_address(answers[0].data)),
            'source': opt.data[6], 'scope': opt.data[7],
            'ttl': answers[0].ttl}


def run_case(daemon_path, stem, expected):
    inputs, rows, provenance = fixture(stem)
    with tempfile.TemporaryDirectory() as folder, socket.socket(
            socket.AF_INET, socket.SOCK_DGRAM) as peer:
        policy = Path(folder) / 'policy.json'
        policy.write_text(json.dumps({
            'cache_directory': 'unused',
            'clients': ['2001:db8:1:100::/56'],
            'advanced': {'groups': [{'name': 'empty'}]},
        }))
        peer.bind(('127.0.0.11', 0))
        peer.settimeout(2)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as observer:
            observer.bind(('127.0.0.1', 0))
            observer.sendto(b'ecs-v6-observer', peer.getsockname())
            marker, source = peer.recvfrom(4096)
            require(marker == b'ecs-v6-observer' and source == observer.getsockname(),
                    'IPv6 covered-client peer observer control failed')
        command = [daemon_path, '--admin-listen', '127.0.0.1:0',
                   '--dns-listen', '[::1]:0', '--upstream-udp',
                   f'127.0.0.11:{peer.getsockname()[1]}', '--ecs-max-v6', '64',
                   '--blocking-config', str(policy)]
        with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as proc:
            try:
                admin = proc.stdout.readline()
                listener = proc.stdout.readline()
                require(admin.startswith('admin listening on 127.0.0.1:')
                        and listener.startswith('DNS listening on [::1]:')
                        and len(expected) == len(rows),
                        'IPv6 covered-client daemon readiness differs')
                destination = ('::1', int(listener.rsplit(':', 1)[1]))
                observations = []
                for step, original, (answer, scope, peer_count) in zip(
                        inputs['steps'], rows, expected, strict=True):
                    require(step['id'] == original['id'],
                            'IPv6 covered-client step order differs')
                    query = bytes.fromhex(original['query_hex'])
                    observed_peers = 0
                    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as client:
                        client.bind((step['client_bind'], 0))
                        client.settimeout(2)
                        client.connect(destination)
                        client.send(query)
                        if peer_count:
                            ready, _, _ = select.select([peer, client], [], [], 2)
                            if peer not in ready:
                                early = client.recv(4096).hex() if client in ready else 'no client reply'
                                raise ValueError(f'IPv6 daemon answered before peer: {early}')
                            outbound, requester = peer.recvfrom(4096)
                            observed_peers += 1
                            require(original['peer'] is not None
                                    and b'\0\0' + outbound[2:] ==
                                        bytes.fromhex(original['peer']['query_hex']),
                                    'IPv6 daemon peer query differs from pinned packet')
                            upstream = bytes.fromhex(original['peer']['response_hex'])
                            peer.sendto(outbound[:2] + upstream[2:], requester)
                        wire = client.recv(4096)
                        reply = check_reply(wire, query, inputs, step, answer, scope)
                    require(not select.select([peer], [], [], 0.05)[0],
                            'IPv6 daemon made an extra peer request')
                    require(observed_peers == peer_count,
                            'IPv6 daemon peer count differs')
                    observations.append({'step': step['id'], **reply,
                                         'peer_requests': observed_peers})
            finally:
                if proc.poll() is None:
                    proc.terminate()
                try:
                    proc.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    raise
        require(proc.returncode == 0, 'IPv6 covered-client daemon shutdown failed')
    return {'variant': inputs['variant'], 'provenance': provenance,
            'observations': observations}


def validate_report(report):
    require(len(report) == len(CASES), 'IPv6 daemon replay case count differs')
    for row, (stem, expected) in zip(report, CASES, strict=True):
        inputs, _, provenance = fixture(stem)
        require(set(row) == {'variant', 'provenance', 'observations'}
                and row['variant'] == inputs['variant']
                and row['provenance'] == provenance,
                'IPv6 daemon replay provenance differs')
        observations = row['observations']
        require(len(observations) == len(expected)
                and all(set(observation) == {
                    'step', 'answer', 'source', 'scope', 'peer_requests', 'ttl'
                } and type(observation['ttl']) is int
                    and 119 <= observation['ttl'] <= 120
                    for observation in observations),
                'IPv6 daemon replay observation fields or TTL differ')
        actual = [(item['step'], item['answer'], item['source'],
                   item['scope'], item['peer_requests']) for item in observations]
        wanted = [(step['id'], answer, step['source'], scope, count)
                  for step, (answer, scope, count) in zip(
                      inputs['steps'], expected, strict=True)]
        require(actual == wanted, 'IPv6 daemon replay outcomes differ')


def main():
    require(len(sys.argv) == 2, 'usage: replay_ecs_v6_covering.py TDNSD')
    report = [run_case(sys.argv[1], stem, expected) for stem, expected in CASES]
    validate_report(report)
    print(json.dumps(report, sort_keys=True))


if __name__ == '__main__':
    main()
