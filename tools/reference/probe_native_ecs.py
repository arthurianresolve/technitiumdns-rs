#!/usr/bin/env python3
"""Measure ECS handling at the opt-in native resolver daemon boundary."""

import hashlib
import ipaddress
import json
from pathlib import Path
import select
import struct
import sys

from compare_policy_lists import require
from compare_resolver_ecs_wire import ecs_option, question_wire
from policy_report_wire import record_sections
from replay_resolver_service import channel, daemon, release


NAME = 'native-ecs-probe.example'
QUESTION = question_wire(NAME)


def query(ident, address):
    option = ecs_option(ipaddress.ip_address(address), 24, 0)
    return (struct.pack('!6H', ident, 0x0100, 1, 0, 0, 1) + QUESTION
            + struct.pack('!BHHIH', 0, 41, 1232, 0, len(option)) + option)


def contains_ecs(data):
    position = 0
    found = False
    while position + 4 <= len(data):
        code, size = struct.unpack_from('!HH', data, position)
        position += 4 + size
        require(position <= len(data), 'native ECS diagnostic OPT length differs')
        found |= code == 8
    require(position == len(data), 'native ECS diagnostic OPT trailer differs')
    return found


def inspect_reply(wire, ident):
    require(len(wire) >= 12 and struct.unpack_from('!6H', wire) ==
            (ident, 0x8180, 1, 1, 0, 1),
            'native ECS diagnostic reply header differs')
    answers, authorities, additional = record_sections(wire)
    require(len(answers) == 1 and not authorities and len(additional) == 1
            and answers[0].owner == NAME and answers[0].kind == 1
            and answers[0].dns_class == 1
            and answers[0].data == ipaddress.ip_address('192.0.2.10').packed
            and 119 <= answers[0].ttl <= 120
            and additional[0].kind == 41,
            'native ECS diagnostic reply sections differ')
    return {'answer': '192.0.2.10', 'ttl': answers[0].ttl,
            'ecs_present': contains_ecs(additional[0].data),
            'opt_data_hex': additional[0].data.hex()}


def run(daemon_path):
    first = query(30001, '198.51.100.0')
    second = query(30002, '198.51.101.0')
    with channel() as peer, daemon(peer) as (client, _):
        client.send(first)
        ready, _, _ = select.select([peer, client], [], [], 3)
        require(peer in ready and client not in ready,
                'native ECS diagnostic first peer timing differs')
        outgoing, requester = peer.recvfrom(4096)
        require(requester[0] == '127.0.0.1'
                and outgoing[12:12 + len(QUESTION)] == QUESTION,
                'native ECS diagnostic peer question differs')
        _, authorities, additional = record_sections(outgoing)
        require(not authorities and len(additional) == 1
                and additional[0].kind == 41,
                'native ECS diagnostic peer sections differ')
        outbound_ecs = contains_ecs(additional[0].data)
        release(peer, (outgoing[:2], QUESTION, requester), '192.0.2.10', 120)
        first_reply = inspect_reply(client.recv(4096), 30001)
        client.send(second)
        ready, _, _ = select.select([peer, client], [], [], 3)
        require(client in ready, 'native ECS diagnostic second reply timed out')
        second_reply = inspect_reply(client.recv(4096), 30002)
        second_peer = peer in ready or bool(select.select([peer], [], [], 0.05)[0])
        require(not second_peer, 'native ECS diagnostic second query reached peer')
    return {
        'case': 'S05-ECS-001', 'path': '--resolver-config/udp',
        'binary_sha256': hashlib.sha256(Path(daemon_path).read_bytes()).hexdigest(),
        'query_input_sha256': hashlib.sha256(first + second).hexdigest(),
        'client_ecs_sources': ['198.51.100.0/24', '198.51.101.0/24'],
        'outbound_ecs_present': outbound_ecs,
        'outbound_opt_data_hex': additional[0].data.hex(),
        'first': {**first_reply, 'peer_requests': 1},
        'second': {**second_reply, 'peer_requests': 0},
        'peer_quiet_window_ms': 50,
    }


def main():
    require(len(sys.argv) == 2, 'usage: probe_native_ecs.py TDNSD')
    print(json.dumps(run(sys.argv[1]), sort_keys=True))


if __name__ == '__main__':
    main()
