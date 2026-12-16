#!/usr/bin/env python3
"""Synthetic S05 forwarding peer on the other end of an isolated veth."""
import asyncio
import copy
import json
from pathlib import Path
import socket
import struct
import sys

PEER = '192.0.2.200'
A = '192.0.2.10'
B = '192.0.2.11'
ADDRESS = '192.0.2.1'
PHASES = (
    ('hickory', 'a-initial', A),
    ('hickory', 'b-initial', B),
    ('hickory', 'a-retained', A),
    ('mock', 'a-initial', A),
    ('mock', 'b-initial', B),
    ('mock', 'a-retained', A),
    ('hickory', 'a-after-removal', A),
    ('mock', 'a-after-removal', A),
    ('hickory', 'b-retained-after-restore', B),
    ('hickory', 'b-restored', B),
    ('mock', 'b-retained-after-restore', B),
    ('mock', 'b-restored', B),
)


def parse_question(packet):
    if len(packet) < 18:
        raise ValueError('incomplete DNS request')
    identifier, flags, questions, answers, authority, _ = struct.unpack_from('!HHHHHH', packet)
    if flags & 0x8000 or questions != 1 or answers or authority:
        raise ValueError('unexpected DNS request header')
    position = 12
    labels = []
    while True:
        if position >= len(packet):
            raise ValueError('incomplete DNS name')
        size = packet[position]
        position += 1
        if size == 0:
            break
        if size > 63 or position + size > len(packet):
            raise ValueError('unexpected DNS label')
        labels.append(packet[position:position + size].decode('ascii').lower())
        position += size
    if position + 4 > len(packet):
        raise ValueError('incomplete DNS question')
    record_type, dns_class = struct.unpack_from('!HH', packet, position)
    if (record_type, dns_class) != (1, 1):
        raise ValueError('expected an IN A question')
    return identifier, flags, '.'.join(labels) + '.', packet[12:position + 4]


def reply(packet):
    identifier, flags, name, question = parse_question(packet)
    response_flags = 0x8080 | (flags & 0x0100)
    header = struct.pack('!HHHHHH', identifier, response_flags, 1, 1, 0, 0)
    answer = b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 60, 4) + socket.inet_aton(ADDRESS)
    return name, header + question + answer


async def serve(record):
    loop = asyncio.get_running_loop()
    failed = loop.create_future()
    with (record / 'peer.jsonl').open('x', encoding='utf-8', buffering=1) as trace:
        class Peer(asyncio.DatagramProtocol):
            def connection_made(self, transport):
                self.transport = transport

            def datagram_received(self, packet, source):
                try:
                    name, response = reply(packet)
                    trace.write(json.dumps({'question': name, 'source': source[0],
                                            'source_port': source[1],
                                            'listener': PEER, 'transport': 'udp'}) + '\n')
                    self.transport.sendto(response, source)
                except Exception as error:
                    if not failed.done():
                        failed.set_exception(error)

        transport, _ = await loop.create_datagram_endpoint(Peer, local_addr=(PEER, 53))
        (record / 'ready').touch(exist_ok=False)
        try:
            await failed
        finally:
            transport.close()


def expected_events():
    return [{'question': f'{backend}-{phase}.lab.example.com.', 'source': source,
             'listener': PEER, 'transport': 'udp'} for backend, phase, source in PHASES]


def check_events(events):
    expected = expected_events()
    normalized = []
    for event in events:
        port = event.get('source_port')
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError('egress peer source port is invalid')
        normalized.append({key: value for key, value in event.items() if key != 'source_port'})
    if normalized != expected:
        for index, (seen, want) in enumerate(zip(normalized, expected)):
            if seen != want:
                raise ValueError(f'egress peer event {index} differs: {seen!r} != {want!r}')
        raise ValueError(f'egress peer event count differs: {len(normalized)} != {len(expected)}')
    return normalized


def check_client(report):
    if report['cases'] != ['S03-EGRESS-001', 'S03-EGRESS-002'] \
            or report['integration'] != 'S05' or report['minimum_quiet_ms'] != 50 \
            or report['quiet_windows_verified'] is not True:
        raise ValueError('egress client metadata differs')
    phases = list(PHASES[:6]) + [
        ('hickory', 'b-missing', B), ('hickory', 'b-retained-after-removal', B), PHASES[6],
        ('mock', 'b-missing', B), ('mock', 'b-retained-after-removal', B), PHASES[7],
        *PHASES[8:],
    ]
    hickory_attempts = {
        'a-initial': 1, 'b-initial': 1, 'a-retained': 0,
        'b-missing': 3, 'b-retained-after-removal': 2, 'a-after-removal': 0,
        'b-retained-after-restore': 1, 'b-restored': 1,
    }
    expected = [dict(backend=backend, phase=phase,
                     question=f'{backend}-{phase}.lab.example.com.',
                     answer=None if phase in ('b-missing', 'b-retained-after-removal') else ADDRESS,
                     error='address_unavailable' if phase in ('b-missing', 'b-retained-after-removal') else None,
                     connection_attempts=hickory_attempts[phase] if backend == 'hickory' else 1)
                for backend, phase, _ in phases]
    if report['trials'] != expected:
        raise ValueError('egress client outcomes differ')


def compare(record):
    client = json.loads((record / 'client.json').read_text())
    check_client(client)
    events = [json.loads(line) for line in (record / 'peer.jsonl').read_text().splitlines()]
    normalized = check_events(events)
    wrong_source = copy.deepcopy(events)
    wrong_source[1]['source'] = A
    missing_query = copy.deepcopy(events)
    missing_query.pop(9)
    hidden_removed_query = copy.deepcopy(events)
    hidden_removed_query.insert(6, {
        'question': 'hickory-b-retained-after-removal.lab.example.com.',
        'source': B, 'source_port': 40000, 'listener': PEER, 'transport': 'udp',
    })
    invalid_port = copy.deepcopy(events)
    invalid_port[0]['source_port'] = 0
    for changed in (wrong_source, missing_query, hidden_removed_query, invalid_port):
        try:
            check_events(changed)
        except ValueError:
            pass
        else:
            raise ValueError('egress peer negative control was accepted')
    changed_attempts = copy.deepcopy(client)
    changed_attempts['trials'][2]['connection_attempts'] = 1
    try:
        check_client(changed_attempts)
    except ValueError:
        pass
    else:
        raise ValueError('egress connection-attempt control was accepted')
    print(json.dumps({'cases': client['cases'], 'integration': client['integration'],
                      'trials': client['trials'],
                      'minimum_quiet_ms': client['minimum_quiet_ms'],
                      'quiet_windows_verified': client['quiet_windows_verified'],
                      'peer_events': normalized,
                      'negative_controls_rejected': 5}, indent=2))


if __name__ == '__main__':
    if len(sys.argv) != 3:
        raise SystemExit('usage: egress_peer.py serve|compare RECORD')
    path = Path(sys.argv[2])
    if sys.argv[1] == 'serve':
        asyncio.run(serve(path))
    elif sys.argv[1] == 'compare':
        compare(path)
    else:
        raise SystemExit('unsupported egress peer mode')
