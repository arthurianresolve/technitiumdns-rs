#!/usr/bin/env python3
"""Candidate-only S05-ECS-001 check for native iterative ECS admission."""

import hashlib
import ipaddress
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import time

from compare_policy_lists import require
from check_iterative_ecs_candidate import (CONTROLS, SOURCES, check_committed_sources,
                                           negative_controls)
from policy_report_wire import read_name, record_sections
from replay_daemon_dnssec import authority, observations
from replay_resolver_service import channel, question


NAME = 'lab.example.com'
PATH = [('127.0.0.12:53', 'com.', 2),
        ('127.0.0.13:53', 'example.com.', 2),
        ('127.0.0.14:53', NAME + '.', 2),
        ('127.0.0.15:53', NAME + '.', 1)]
DNSSEC_PATH = PATH + [
    ('127.0.0.15:53', NAME + '.', 48),
    ('127.0.0.14:53', NAME + '.', 43),
    ('127.0.0.14:53', 'example.com.', 48),
    ('127.0.0.13:53', 'example.com.', 43),
    ('127.0.0.13:53', 'com.', 48),
    ('127.0.0.12:53', 'com.', 43),
    ('127.0.0.12:53', '.', 48),
]
ROOT = Path(__file__).resolve().parents[2]


def send(client, name, ident):
    wire = (struct.pack('!6H', ident, 0x100, 1, 0, 0, 1)
            + question({'name': name})
            + struct.pack('!BHHIH', 0, 41, 1232, 0x8000, 0))
    client.send(wire)
    return wire


def trace_path(rows):
    require(all(row['source'] == '127.0.0.22'
                and row['ecs'] is False and row['rd'] is False
                and row['cd'] is False and row['do'] is True
                for row in rows), f'iterative peer flags or source changed: {rows}')
    return [(row['listener'], row['name'], row['type']) for row in rows]


def verify_leaf_response(row):
    wire = bytes.fromhex(row['response_hex'])
    ident, flags = struct.unpack_from('!HH', wire)
    name, end = read_name(wire, 12)
    answers, _, additional = record_sections(wire)
    require(ident == row['request_id'] and flags & 0x8000
            and name == NAME and wire[end:end + 4] == b'\x00\x01\x00\x01'
            and any(answer.kind == 1 and answer.data == bytes([192, 0, 2, 1])
                    for answer in answers)
            and len(additional) == 1 and additional[0].kind == 41
            and additional[0].data == b'\x00\x08\x00\x07\x00\x01\x18\x18\xc6\x33\x64',
            'serialized iterative leaf response lacks the pinned unsolicited ECS option')


def exchange(client, ident):
    sent = send(client, NAME, ident)
    reply = client.recv(4096)
    flags = struct.unpack_from('!H', reply, 2)[0]
    answers, authorities, additional = record_sections(reply)
    require(reply[:2] == sent[:2] and flags & 0x8000
            and flags & 15 == 2 and not flags & 0x20
            and not answers and not authorities
            and len(additional) == 1 and additional[0].kind == 41
            and additional[0].data == b'',
            f'iterative invalid ECS answer was admitted: {reply.hex()}')
    no_client_ecs(additional[0].data)
    return {'rcode': flags & 15, 'ad': bool(flags & 0x20),
            'answers': [row.kind for row in answers], 'client_ecs': None,
            'ede': []}


def no_client_ecs(data):
    while data:
        require(len(data) >= 4, 'truncated client EDNS option')
        code, size = struct.unpack_from('!HH', data)
        require(code != 8 and len(data) >= 4 + size,
                'unsolicited ECS leaked into the client reply')
        data = data[4 + size:]


def compare():
    results = [compare_profile(validate) for validate in (False, True)]
    return [profile for profile, _ in results], [pid for _, ids in results for pid in ids]


def compare_profile(validate):
    with authority('iterative', 'signed', validate) as (client, root, peer):
        normal_peer_pid = peer.pid
        sent = send(client, NAME, 49500)
        reply = client.recv(4096)
        flags = struct.unpack_from('!H', reply, 2)[0]
        answers, authorities, additional = record_sections(reply)
        require(reply[:2] == sent[:2] and flags & 0x8000
                and flags & 15 == 0 and bool(flags & 0x20) is validate
                and [row.kind for row in answers] == [1, 46]
                and not authorities
                and answers[0].kind == 1
                and answers[0].data == bytes([192, 0, 2, 1])
                and len(additional) == 1 and additional[0].kind == 41
                and additional[0].ttl == 0x8000,
                f'plain iterative leaf control did not resolve: {reply.hex()}')
        signature = answers[1]
        require(signature.owner == NAME and signature.dns_class == 1
                and len(signature.data) >= 18,
                'plain iterative RRSIG owner or header changed')
        covered, algorithm, labels, original_ttl, expiry, inception, _key_tag = (
            struct.unpack_from('!HBBIIIH', signature.data))
        signer, signature_start = read_name(reply, signature.offset + 18)
        require(covered == 1 and algorithm == 15 and labels == 3
                and original_ttl == 60 and inception < expiry
                and signer == NAME
                and signature.offset + len(signature.data) - signature_start == 64,
                'plain iterative RRSIG structure changed')
        no_client_ecs(additional[0].data)
        baseline = observations(root)
        require(trace_path(baseline) == (DNSSEC_PATH if validate else PATH),
                f'plain iterative control did not reach all authorities: {baseline}')
        normal_reply = {'rcode': flags & 15, 'ad': bool(flags & 0x20),
                        'answers': [row.kind for row in answers],
                        'address': str(ipaddress.IPv4Address(answers[0].data)),
                        'client_ecs': None, 'do': bool(additional[0].ttl & 0x8000)}

    with authority('iterative', 'unsolicited_ecs', validate,
                   clients='127.0.0.0/8', failure_secs=1,
                   client_ms=2500, worker_ms=4000) as (client, root, peer):
        invalid_peer_pid = peer.pid
        with channel('127.0.0.31') as first, channel('127.0.0.32') as second:
            first.connect(client.getpeername())
            second.connect(client.getpeername())
            cold_source = first.getsockname()[0]
            warm_source = second.getsockname()[0]
            require(cold_source == '127.0.0.31' and warm_source == '127.0.0.32',
                    'iterative ECS clients did not bind distinct loopback addresses')
            cold_reply = exchange(first, 49501)
            cold = observations(root)
            require(trace_path(cold) == PATH,
                    f'iterative peer path unobserved: {cold}')
            leaf = next(row for row in cold if row.get('response_hex'))
            verify_leaf_response(leaf)
            warm_reply = exchange(second, 49502)
            require(observations(root) == cold,
                    'second client reached an iterative peer during failure retention')
            time.sleep(1.05)
            recovery_reply = exchange(second, 49503)
            recovery = observations(root)
            require(trace_path(recovery[len(cold):]) == PATH[-1:],
                    f'expired failure did not refetch the invalid leaf: {recovery}')
            verify_leaf_response(recovery[-1])
        print(f'iterative validation={validate} ECS-free cold {len(cold)} peer requests, '
              f'warm 0, after failure expiry {len(recovery) - len(cold)}; '
              'all client replies SERVFAIL without AD or ECS')
        profile = {'validation': validate, 'normal_peer_path': trace_path(baseline),
                   'normal_reply': normal_reply,
                   'invalid_peer_path': trace_path(cold),
                   'cold_peer_requests': len(cold), 'warm_peer_requests': 0,
                   'post_expiry_peer_requests': len(recovery) - len(cold),
                   'cold_client_source': cold_source,
                   'warm_client_source': warm_source,
                   'post_expiry_client_source': warm_source,
                   'cold_reply': cold_reply, 'warm_reply': warm_reply,
                   'post_expiry_reply': recovery_reply,
                   'peer_response_ecs': {'family': 1, 'source': 24, 'scope': 24,
                                         'address': '198.51.100.0'}}
        return profile, [normal_peer_pid, invalid_peer_pid]


def write_report(path, profiles, peer_ids):
    commit = check_committed_sources(ROOT)
    negative_controls(profiles, signature_complete=True)

    def sha(source):
        return hashlib.sha256(Path(source).read_bytes()).hexdigest()

    result = {
        'case': 'S05-ECS-001',
        'source_commit': commit,
        'source_sha256': {source: sha(ROOT / source) for source in SOURCES},
        'daemon_executable_sha256': sha(sys.argv[1]),
        'peer_executable_sha256': sha(sys.argv[2]),
        'process_ids': [os.getpid(), *peer_ids],
        'controls_rejected': list(CONTROLS),
        'profiles': profiles,
    }
    path.write_text(json.dumps(result, indent=2) + '\n')


if __name__ == '__main__':
    require(len(sys.argv) in (4, 5) and os.readlink('/proc/self/ns/net') != sys.argv[3],
            'iterative ECS replay requires an isolated network namespace')
    links = json.loads(subprocess.check_output(['ip', '-j', 'link', 'show'], text=True))
    routes = json.loads(subprocess.check_output(['ip', '-j', '-4', 'route', 'show'], text=True))
    v6_routes = json.loads(subprocess.check_output(['ip', '-j', '-6', 'route', 'show'], text=True))
    require({link['ifname'] for link in links} == {'lo'} and not routes and not v6_routes,
            'iterative ECS replay namespace has another interface or route')
    profiles, peer_ids = compare()
    if len(sys.argv) == 5:
        write_report(Path(sys.argv[4]), profiles, peer_ids)
