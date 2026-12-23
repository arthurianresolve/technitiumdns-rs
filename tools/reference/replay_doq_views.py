"""Replay S05-FORWARD-005 against the paired Advanced Forwarding wire capture."""

import argparse
import asyncio
from contextlib import ExitStack
from importlib.metadata import version
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import HandshakeCompleted, StreamDataReceived

from compare_policy_lists import require
from replay_native_stale_referral import require_isolated_namespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools/perf'))
from check_route_limits import daemon
from profile_forwarding_tls import read_ready, sha256


async def replay(binary, spec, rows, folder, reuse, record=None):
    """Count authenticated connections and compare the bytes at both DNS boundaries."""
    answers = {bytes.fromhex(peer['query_hex']): bytes.fromhex(peer['response_hex'])
               for row in rows for peer in row['peers']}
    accepted, requests = [], []
    handshakes, peer_events, client_events = [], [], []

    class Peer(QuicConnectionProtocol):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.frames = {}

        def quic_event_received(self, event):
            if isinstance(event, HandshakeCompleted):
                require(event.alpn_protocol == 'doq', 'incorrect QUIC ALPN')
                accepted.append(self)
                if record is not None:
                    handshakes.append(dict(connection=len(accepted) - 1, alpn=event.alpn_protocol,
                                           local=self._transport.get_extra_info('sockname'),
                                           remote=self._quic._network_paths[0].addr))
            if isinstance(event, StreamDataReceived):
                frame = self.frames.setdefault(event.stream_id, bytearray())
                frame.extend(event.data)
                if event.end_stream:
                    del self.frames[event.stream_id]
                    query = bytes(frame[2:])
                    require(len(query) == int.from_bytes(frame[:2], 'big'), 'invalid DoQ length')
                    answer = answers[query]
                    requests.append((accepted.index(self), query.hex()))
                    if record is not None:
                        peer_events.append(dict(connection=accepted.index(self), stream=event.stream_id,
                                                query_hex=query.hex(), response_hex=answer.hex()))
                    self._quic.send_stream_data(event.stream_id,
                                                len(answer).to_bytes(2, 'big') + answer,
                                                end_stream=True)
                    self.transmit()

    config = QuicConfiguration(is_client=False, alpn_protocols=['doq'])
    config.load_cert_chain(folder / 'cert.pem', folder / 'key.pem')
    server = await serve('127.0.0.11', 53011, configuration=config, create_protocol=Peer)
    with ExitStack() as stack:
        stack.callback(server.close)
        proc = stack.enter_context(daemon(binary, '--dns-listen', '127.0.0.1:0',
                                          '--forwarding-config', folder / 'forwarding.json',
                                          '--forwarding-ca', folder / 'cert.pem',
                                          *(['--forwarder-doq-reuse'] if reuse else [])))
        listener = read_ready(proc)
        if record is not None:
            daemon_netns = os.readlink(f'/proc/{proc.pid}/ns/net')
        clients = {}
        for address in spec['forwarding']['networkGroupMap']:
            host = address.split('/')[0]
            client = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
            client.bind((host, 0))
            client.setblocking(False)
            clients[host] = client
        observed = []
        loop = asyncio.get_running_loop()
        for row in rows:
            client = clients[row['client'].split(':')[0]]
            start = len(requests)
            peer_start = len(peer_events)
            await loop.sock_sendto(client, bytes.fromhex(row['query_hex']), listener)
            reply, remote = await asyncio.wait_for(loop.sock_recvfrom(client, 4096), 4)
            require(remote == listener and reply.hex() == row['response_hex'],
                    f"client reply differs at {row['id']}")
            observed_from = time.monotonic()
            await asyncio.sleep(spec['observation_ms'] / 1000)
            observed_ms = (time.monotonic() - observed_from) * 1000
            step = requests[start:]
            require([query for _, query in step] == [peer['query_hex'] for peer in row['peers']],
                    f"peer trace differs at {row['id']}")
            observed.append([connection for connection, _ in step])
            if record is not None:
                client_events.append(dict(id=row['id'], source=client.getsockname(), remote=remote,
                                          socket_family=int(client.family), socket_type=int(client.type),
                                          query_hex=row['query_hex'], response_hex=reply.hex(),
                                          observed_ms=observed_ms, peers=peer_events[peer_start:]))
        expected = [[0], [0], [1], [0], [], [1], []] if reuse else [[0], [1], [2], [3], [], [4], []]
        require(observed == expected and len(accepted) == (2 if reuse else 5),
                'view connection partition changed')
    # asyncio releases the listening socket on the next event-loop iteration.
    await asyncio.sleep(0)
    if record is not None:
        record.write_text(json.dumps(dict(schema=1, reuse=reuse, worker_pid=os.getpid(), daemon_pid=proc.pid,
                                          parent_netns=os.environ['TDNS_STALE_PARENT_NETNS'],
                                          worker_netns=os.readlink('/proc/self/ns/net'), daemon_netns=daemon_netns,
                                          listener=listener, exit_code=proc.returncode,
                                          configuration=json.loads((folder / 'forwarding.json').read_bytes()),
                                          certificate_sha256=sha256(folder / 'cert.pem'),
                                          handshakes=handshakes, clients=client_events), indent=2) + '\n')
    return dict(reuse=reuse, matching_client_replies=len(rows), connections=len(accepted),
                peer_connections_by_step=observed)


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--record-dir', type=Path)
    args = parser.parse_args()
    binary = args.binary.resolve()
    require_isolated_namespace()
    if args.record_dir is not None:
        args.record_dir.mkdir()
    source = ROOT / 'evidence/s05/resolver-doq-views-reference.json'
    inputs = ROOT / 'evidence/s05/resolver-doq-views-inputs.json'
    original = json.loads(source.read_bytes())
    spec = json.loads(inputs.read_bytes())
    require(original['input_sha256'] == sha256(inputs), 'original inputs differ')
    with tempfile.TemporaryDirectory() as work:
        folder = Path(work)
        (folder / 'forwarding.json').write_text(json.dumps(spec['forwarding']))
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt',
                        'ec_paramgen_curve:prime256v1', '-nodes', '-days', '1',
                        '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
                        '-addext', 'basicConstraints=critical,CA:FALSE', '-addext',
                        'extendedKeyUsage=serverAuth', '-keyout', str(folder / 'key.pem'),
                        '-out', str(folder / 'cert.pem')], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        if args.record_dir is not None:
            (args.record_dir / 'certificate.pem').write_bytes((folder / 'cert.pem').read_bytes())
        runs = [await replay(binary, spec, original['trial']['rows'], folder, reuse,
                             None if args.record_dir is None else args.record_dir / f'{index}.json')
                for index, reuse in enumerate((False, True, True, False))]
        print(json.dumps(dict(case=spec['case'], reference_sha256=sha256(source),
                              daemon_sha256=sha256(binary), aioquic=version('aioquic'),
                              runs=runs), indent=2))


if __name__ == '__main__':
    asyncio.run(main())
