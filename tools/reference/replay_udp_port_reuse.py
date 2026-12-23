"""Check delayed DNS replies after literal UDP source-port reuse in an isolated namespace."""

import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import select
import struct
import subprocess
import sys

from observe_s05_cache import sha
from policy_report_wire import sections
from replay_resolver_service import OPT, channel, daemon, hold, receive, require, send, target
from runtime_source import capture_runtime_source


ROOT = Path(__file__).resolve().parents[2]


def response(request, address):
    ident, question, _ = request
    answer = b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 60, 4) + ipaddress.ip_address(address).packed
    return ident + struct.pack('!5H', 0x8180, 1, 1, 0, 1) + question + answer + OPT


def check_reply(client, query, name, address):
    wire = bytes.fromhex(receive(client, query)['response_hex'])
    answers, authority, extra = sections(wire, answer_owner=name)
    require(wire[2:4] == bytes.fromhex('8180') and not authority and
            answers == [(1, 60, ipaddress.ip_address(address).packed)] and extra == [(41, 0, b'')],
            'reused UDP port returned the wrong answer or diagnostic')


def trial(kind):
    previous = {}
    processes = []
    with channel('127.0.0.11') as peer:
        peer.settimeout(4)
        route = target(peer, '127.0.0.22')
        with daemon(peer, views=[dict(clients='127.0.0.1/32', default=route)],
                    processes=processes) as (client, _):
            for attempt in range(16):
                name = 'q' + str(attempt) + '.port-reuse.lab.example.com'
                sent = send(client, name, 31000 + attempt)
                request = hold(peer, name, source='127.0.0.22', dnssec_ok=True)
                ident, _, remote = request
                prior = previous.get(remote)
                if prior is not None and prior[0] != ident:
                    packets = [prior[1]] if kind == 'complete' else [prior[1][:3], prior[1][:1]]
                    for packet in packets:
                        peer.sendto(packet, remote)
                    require(not select.select([client, peer], [], [], .1)[0],
                            'old transaction completed or retried the current lookup')
                    peer.sendto(response(request, '192.0.2.2'), remote)
                    check_reply(client, sent, name, '192.0.2.2')
                    warm = send(client, name, 31100)
                    check_reply(client, warm, name, '192.0.2.2')
                    require(not select.select([peer], [], [], .1)[0], 'warm read repeated peer work')
                    return dict(kind=kind, pid=processes[0].pid, previous_transactions=attempt,
                                same_source_port=True, distinct_ids=True, old_transaction_completed=True,
                                quiet_window_ms=100, early_client_reply=False, extra_peer_queries=0,
                                address='192.0.2.2', ttl=60, warm_peer_queries=0,
                                injected_lengths=[len(packet) for packet in packets],
                                injected_sha256=[hashlib.sha256(packet).hexdigest() for packet in packets])
                wire = response(request, '192.0.2.1')
                peer.sendto(wire, remote)
                check_reply(client, sent, name, '192.0.2.1')
                previous[remote] = (ident, wire)
    raise ValueError('no distinct-ID source-port reuse observed')


def validate(report):
    require(report['case'] == 'S05-SHARING-002' and
            report['case_ids'] == ['S05-UDP-STALE-ID', 'S05-UDP-STALE-MALFORMED'],
            'UDP reuse case identity differs')
    require([row['kind'] for row in report['trials']] == ['complete', 'malformed'],
            'UDP reuse trial missing')
    require(len({row['pid'] for row in report['trials']}) == 2, 'UDP reuse process repeated')
    for row in report['trials']:
        require(1 <= row['previous_transactions'] < 16 and row['same_source_port'] is True
                and row['distinct_ids'] is True and row['old_transaction_completed'] is True
                and row['quiet_window_ms'] == 100 and row['early_client_reply'] is False
                and row['extra_peer_queries'] == row['warm_peer_queries'] == 0
                and row['address'] == '192.0.2.2' and row['ttl'] == 60,
                'literal UDP source-port reuse outcome differs')
        require((row['injected_lengths'] == [3, 1] if row['kind'] == 'malformed'
                 else len(row['injected_lengths']) == 1 and row['injected_lengths'][0] > 12),
                'UDP reuse packet form differs')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('daemon', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    parent = os.environ.get('TDNS_REUSE_PARENT_NETNS')
    require(parent is not None and os.readlink('/proc/self/ns/net') != parent and
            [line.split(':', 1)[0].strip()
             for line in Path('/proc/net/dev').read_text().splitlines()[2:]] == ['lo'],
            'use a fresh isolated namespace for UDP port reuse')
    Path('/proc/sys/net/ipv4/ip_local_port_range').write_text('40000 40001\n')
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    # The existing daemon helper reads its executable from argv[1].
    sys.argv[1] = str(args.daemon)
    report = dict(schema=1, case='S05-SHARING-002',
                  case_ids=['S05-UDP-STALE-ID', 'S05-UDP-STALE-MALFORMED'],
                  source_commit=commit, runtime_source=capture_runtime_source(ROOT, commit),
                  source_sha256=sha(Path(__file__)), binary_sha256=sha(args.daemon),
                  ephemeral_port_range=[40000, 40001], trials=[trial(kind) for kind in ('complete', 'malformed')])
    observations = os.environ.get('TDNS_SYNTHETIC_CACHE_OBSERVATIONS')
    report['snapshots'] = ([json.loads(line) for line in Path(observations).read_text().splitlines()]
                           if observations and Path(observations).exists() else [])
    validate(report)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(args.output)


if __name__ == '__main__':
    main()
