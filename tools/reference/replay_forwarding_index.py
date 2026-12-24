"""Exercise imported forwarding through the daemon with physical UDP peers."""

from contextlib import contextmanager, ExitStack
import json
import os
import select
import socket
import struct
import subprocess
import time

from compare_policy_lists import require
import forwarding_index_case as case
from policy_report_wire import read_name

MARKER = 'synthetic-forwarding-index '
ADDRESSES = {peer: f'192.0.2.{10 + index}' for index, peer in enumerate(case.PEERS)}


def query_wire(ident, name):
    labels = b''.join(bytes([len(label)]) + label.encode('ascii') for label in name.split('.') if label)
    return struct.pack('!6H', ident, 0x100, 1, 0, 0, 1) + labels + b'\0\0\1\0\1' + struct.pack('!BHHIH', 0, 41, 1232, 0, 0)


def channel(ip, port=0):
    value = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    value.bind((ip, port)); value.settimeout(4)
    return value


def ready_line(stream):
    result = bytearray(); deadline = time.monotonic() + 5
    while not result.endswith(b'\n'):
        require(len(result) < 2048 and select.select([stream], [], [], max(0, deadline - time.monotonic()))[0],
                'forwarding-index daemon readiness timed out')
        part = os.read(stream.fileno(), 1)
        require(part, 'forwarding-index daemon exited before readiness')
        result.extend(part)
    return result.decode().strip()


@contextmanager
def daemon(binary, folder, name, document=None):
    command = [str(binary), '--admin-listen', '127.0.0.1:0', '--dns-listen', '127.0.0.1:0',
               '--upstream-udp', '127.0.0.1:54165']
    config = None
    if document is not None:
        config = folder / f'{name}.json'; config.write_text(json.dumps(document, separators=(',', ':')) + '\n')
        command.extend(['--forwarding-config', str(config)])
    error = folder / f'{name}.stderr'
    with error.open('wb') as stderr, subprocess.Popen(command, stdout=subprocess.PIPE, stderr=stderr, bufsize=0) as process:
        try:
            require(ready_line(process.stdout).startswith('admin listening on '), 'forwarding-index admin readiness differs')
            line = ready_line(process.stdout)
            require(line.startswith('DNS listening on 127.0.0.1:'), 'forwarding-index DNS readiness differs')
            endpoint = ('127.0.0.1', int(line.rsplit(':', 1)[1]))
            require(os.readlink(f'/proc/{process.pid}/ns/net') == os.readlink('/proc/self/ns/net'),
                    'forwarding-index daemon escaped its namespace')
            yield process, endpoint, error, config
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(5)
                except subprocess.TimeoutExpired:
                    process.kill(); process.wait()
                    raise
    require(process.returncode == 0, 'forwarding-index daemon shutdown failed')


def exchange(client, clients, peers, ident, name):
    sockets = [*clients, *peers]
    require(not select.select(sockets, [], [], 0)[0], 'forwarding-index pending packet before request')
    request = query_wire(ident, name); client.send(request); upstream = []
    deadline = time.monotonic() + 4
    while True:
        ready = select.select(sockets, [], [], max(0, deadline - time.monotonic()))[0]
        require(ready, 'forwarding-index reply timed out')
        if client in ready:
            reply = client.recv(65535)
            require(reply[:2] == request[:2], 'forwarding-index client reply is uncorrelated')
            break
        peer = ready[0]
        require(peer in peers and len(upstream) < 4, 'forwarding-index unexpected client or peer work')
        packet, source = peer.recvfrom(65535)
        observed, end = read_name(packet, 12)
        require(source[0] == '127.0.0.1' and observed == name and
                struct.unpack_from('!HH', packet, 2) == (0x100, 1) and
                packet[end:end + 4] == b'\0\1\0\1', 'forwarding-index upstream question differs')
        address = ADDRESSES[peers[peer]]
        response = packet[:2] + struct.pack('!5H', 0x8180, 1, 1, 0, 0) + packet[12:end + 4]
        response += b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 60, 4) + socket.inet_aton(address)
        sent = peer.sendto(response, source)
        upstream.append(dict(peer=peers[peer], source=list(source), destination=list(peer.getsockname()),
                             sent_bytes=sent, query_hex=packet.hex(), response_hex=response.hex()))
    started = time.monotonic()
    require(not select.select(sockets, [], [], case.QUIET_MS / 1000)[0], 'forwarding-index late peer or client work')
    return dict(query_hex=request.hex(), response_hex=reply.hex(), upstream=upstream,
                quiet_ms=(time.monotonic() - started) * 1000)


def worker(binary, folder):
    data = case.inputs(); ident = case.FIRST
    with ExitStack() as stack:
        peers = {stack.enter_context(channel('127.0.0.1', 54161 + i)): peer for i, peer in enumerate(case.PEERS)}
        with daemon(binary, folder, 'setup') as (process, endpoint, error, config):
            with channel(case.CLIENTS[0]) as client:
                client.connect(endpoint)
                row = exchange(client, [client], peers, ident, 'probe.example.com')
                print(json.dumps(dict(id=ident, case_id='S05-FORWARD-001', order='setup', mode='fallback',
                      name='probe.example.com', client=case.CLIENTS[0], phase='cold', daemon_pid=process.pid,
                      stderr=error.name, config_sha256=None, **row)), flush=True)
        for snapshot in case.selector_wrapper(data):
            with daemon(binary, folder, snapshot['snapshot'], snapshot['document']) as (process, endpoint, error, config):
                with ExitStack() as clients_stack:
                    clients = {ip: clients_stack.enter_context(channel(ip)) for ip in case.CLIENTS}
                    for client in clients.values(): client.connect(endpoint)
                    offset = 0
                    for query in data['queries']:
                        for phase in ('cold', 'warm'):
                            ident += 1
                            row = exchange(clients[query['client']], list(clients.values()), peers, ident, query['name'])
                            lines = error.read_text().splitlines()
                            events = [json.loads(line[len(MARKER):]) for line in lines if line.startswith(MARKER)]
                            observed = events[offset:]; offset = len(events)
                            print(json.dumps(dict(id=ident, case_id='S05-FORWARD-001', order=snapshot['snapshot'], mode='control',
                                  name=query['name'], client=query['client'], phase=phase, daemon_pid=process.pid,
                                  stderr=error.name, config_sha256=case.sha(config), selections=observed, **row)), flush=True)
            require(not select.select(list(peers), [], [], 0)[0], 'forwarding-index peer work after shutdown')
