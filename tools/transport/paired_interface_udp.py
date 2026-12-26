#!/usr/bin/env python3
"""S03-UDP-DEST-002. Compare wildcard forwarding across two identical link-local networks."""

from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import select
import socket
import struct
import subprocess
import sys
import time

import multi_interface_udp as links
from multi_interface_udp import ROOT, digest, identity, require, tell

SELF = Path(__file__).resolve()
PORT = 54053
MANIFEST = ROOT/'evidence/s00/review-2026-12-15/reproduction.json'
CASE = 'S03-UDP-DEST-002'


def request(family, turn, link):
    return dict(action='send', family=family, port=PORT, kind=1,
                id=family*100 + 10*turn + link, name=f'q045-{family}-{turn}-{link}.lab.example.com')


def expected(query, turn, link):
    ip = f'192.0.2.{50 + turn*2 + link}'
    wire = query[:2] + struct.pack('!5H', 0x8180, 1, 1, 0, 0) + query[12:]
    return wire + b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 60, 4) + socket.inet_aton(ip)


def exchange(clients, upstream, family, turn):
    held, fast = turn, 1-turn
    pending = {}
    sent = []
    for link in (held, fast):
        command = request(family, turn, link)
        client = tell(clients[link], command)
        wire = bytes.fromhex(client['query'])
        require(wire == links.question(command['id'], command['name'], 1), 'client query changed')
        forwarded, peer = upstream.recvfrom(4096)
        require(peer[0] == '127.0.0.1' and forwarded[12:len(wire)] == wire[12:],
                'unexpected controlled peer request')
        pending[link] = (forwarded[:2] + expected(wire, turn, link)[2:], peer)
        sent.append(dict(link=link, destination=client['destination'], query=client['query'],
                         upstream=forwarded.hex()))
    received = []
    for link in (fast, held):
        response, peer = pending[link]
        require(upstream.sendto(response, peer) == len(response), 'short upstream reply')
        result = tell(clients[link], {'action': 'receive'})
        received.append(dict(link=link, **result))
        if link == fast:
            require(tell(clients[held], {'action': 'quiet'}) == {'quiet': True}, 'early held response')
    require(not select.select([upstream], [], [], .15)[0], 'extra forwarded query')
    for client in clients:
        require(tell(client, {'action': 'quiet'}) == {'quiet': True}, 'extra client reply')
    return dict(sent=sent, received=received, held_quiet=True, no_extras=True)


def phase(actor, family, clients, outer, output, binary, dotnet):
    folder = output/f'v{family}'
    folder.mkdir()
    bind = '::' if family == 6 else '0.0.0.0'
    listen = f'[::]:{PORT}' if family == 6 else f'{bind}:{PORT}'
    with ExitStack() as stack:
        upstream = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        upstream.bind(('127.0.0.1', 0))
        upstream.settimeout(4)
        endpoint = f'127.0.0.1:{upstream.getsockname()[1]}'
        if actor == 'reference':
            cmd = [dotnet, binary, outer, MANIFEST, folder, listen, endpoint]
            ready = 'ready'
        else:
            policy = folder/'blocking.json'
            listeners, groups = [], []
            for i in range(2):
                scope = socket.if_nametoindex(f's03s{i}')
                local = f'[fe80::53%{scope}]' if family == 6 else f'{links.NETWORKS[i]}.1'
                listeners.append(dict(endpoint=f'{local}:{PORT}', group=f'link{i}'))
                groups.append(dict(name=f'link{i}', block=[request(family, turn, 1-i)['name'] for turn in (0, 1)],
                                   response=dict(kind='nx_domain')))
            policy.write_text(json.dumps(dict(cache_directory=str(folder/'feeds'),
                                              clients=['192.0.2.2/32', '198.51.100.2/32', 'fe80::1/128'],
                                              advanced=dict(listeners=listeners, groups=groups))))
            cmd = [binary, '--admin-listen', '127.0.0.1:0', '--dns-listen', listen,
                   '--upstream-udp', endpoint, '--blocking-config', policy]
            ready = 'DNS listening on ' + listen
        log = folder/'stdout'
        daemon = stack.enter_context(subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=stack.enter_context(log.open('wb')),
            stderr=stack.enter_context((folder/'stderr').open('wb')) if actor == 'reference' else subprocess.PIPE))
        stack.callback(links.stop, daemon)
        deadline = time.monotonic() + 10
        while ready not in log.read_text().splitlines():
            if daemon.poll() is not None and daemon.stderr:
                (folder/'stderr').write_bytes(daemon.stderr.read())
            require(daemon.poll() is None and time.monotonic() < deadline, 'daemon startup failed')
            time.sleep(.02)
        report = dict(family=family, daemon=identity(daemon.pid), executable=digest(f'/proc/{daemon.pid}/exe'))
        if actor == 'rust':
            report['counter_schema_version'] = 1
            report['counter_event_keys'] = sorted(links.EVENTS)
            report['initial'] = links.snapshot(daemon)
        report['turns'] = [exchange(clients, upstream, family, turn) for turn in (0, 1)]
        if actor == 'reference':
            daemon.stdin.write(b'stop\n')
            daemon.stdin.flush()
        else:
            report['final'] = links.snapshot(daemon)
            daemon.terminate()
        report['exit'] = daemon.wait(timeout=5)
        require(report['exit'] == 0, 'daemon shutdown failed')
        if actor == 'reference':
            events = [json.loads(row) for row in log.read_text().splitlines() if row.startswith('{')]
            logs = '\n'.join(path.read_text() for path in (folder/'logs').glob('*.log'))
            report.update(events[0], context=events[1:-1], counts=events[-1]['destination_counts'],
                          failed_binds=re.findall(r'\[(\[.*?\]:\d+)\] \[UDP\] DNS Server failed to bind\.', logs))
        for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
            with socket.socket(socket.AF_INET6 if family == 6 else socket.AF_INET, kind) as rebound:
                rebound.bind((bind, PORT))
        report['rebound'] = True
        return report


def namespace(actor, output, outer, binary, dotnet):
    require(os.readlink('/proc/self/ns/net') != outer and socket.if_nameindex() == [(1, 'lo')],
            'private server namespace required')
    with ExitStack() as stack:
        clients = []
        for i in range(2):
            process = stack.enter_context(subprocess.Popen(
                ['unshare', '--net', '--', sys.executable, '-B', links.SELF, 'client', str(i)],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1,
                stderr=stack.enter_context((output/f'client-{i}.log').open('w'))))
            stack.callback(links.stop, process)
            clients.append(process)
        peers = links.configure(clients)
        capture_inputs = {
            'harnesses_sha256': {
                'paired_interface_udp.py': links.digest(SELF),
                'multi_interface_udp.py': links.digest(links.SELF),
            },
            'reference_probe': None,
        }
        if actor == 'reference':
            capture_inputs['reference_probe'] = {
                'assembly_sha256': links.digest(binary),
                'dotnet_host_sha256': links.digest(dotnet),
                'source_sha256': links.digest(ROOT/'tools/reference/WildcardUdp/Program.cs'),
                'project_sha256': links.digest(ROOT/'tools/reference/WildcardUdp/WildcardUdp.csproj'),
            }
        report = dict(actor=actor, server=identity(), clients=peers,
                      interfaces=[socket.if_nametoindex(f's03s{i}') for i in range(2)],
                      ephemeral=list(map(int, Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split())),
                      capture_inputs=capture_inputs, phases=[])
        for family in (4, 6):
            report['phases'].append(phase(actor, family, clients, outer, output, binary, dotnet))
            (output/'raw.json').write_text(json.dumps(report, indent=2)+'\n')


if __name__ == '__main__':
    if len(sys.argv) != 6 or sys.argv[1] not in {'reference', 'rust'}:
        raise SystemExit('usage: paired_interface_udp.py reference|rust OUTPUT OUTER BINARY DOTNET')
    output = Path(sys.argv[2]).resolve()
    require(not output.exists(), 'capture output already exists')
    output.mkdir(parents=True)
    namespace(sys.argv[1], output, sys.argv[3], Path(sys.argv[4]).resolve(), Path(sys.argv[5]).resolve())
