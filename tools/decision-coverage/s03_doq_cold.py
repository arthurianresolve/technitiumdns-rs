#!/usr/bin/env python3
"""Control for the DoQ retry guard with just one fresh request before peer closure."""

import argparse
import asyncio
from importlib.metadata import version
import json
import os
from pathlib import Path
import socket
import tempfile
from unittest.mock import patch

import s03_matrix as matrix
from s03_daemon_loopback_policy import ROOT, sha, llvm_tools


async def observe(binary, folder, raw):
    from doq_cache_trials import certificates, daemon, read_ready
    from doq_stream_cases import failed
    from aioquic.asyncio import QuicConnectionProtocol, serve
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.events import HandshakeCompleted, StreamDataReceived

    if version('aioquic') != '1.3.0':
        raise ValueError('expected aioquic 1.3.0')
    row = json.loads((ROOT / 'evidence/s05/resolver-doq-views-reference.json').read_bytes())['trial']['rows'][0]
    spec = json.loads((ROOT / 'evidence/s05/resolver-doq-views-inputs.json').read_bytes())
    route = folder / 'route.json'
    route.write_text(json.dumps(spec['forwarding']))
    certificates(folder)
    ready = asyncio.Event()
    connections, frames = [], []

    class Peer(QuicConnectionProtocol):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            limit = self._quic._local_max_streams_bidi
            limit.value = limit.sent = 0

        def quic_event_received(self, event):
            if isinstance(event, HandshakeCompleted):
                connections.append((self, event.alpn_protocol))
                ready.set()
            if isinstance(event, StreamDataReceived):
                frames.append(event.stream_id)

    config = QuicConfiguration(is_client=False, alpn_protocols=['doq'])
    config.load_cert_chain(folder / 'cert.pem', folder / 'key.pem')
    server = await serve('127.0.0.11', 53011, configuration=config, create_protocol=Peer)
    try:
        with patch.dict(os.environ, LLVM_PROFILE_FILE=str(raw)), daemon(
            binary, '--dns-listen', '127.0.0.1:0', '--forwarding-config', route,
            '--forwarder-doq-reuse', '--forwarding-ca', folder / 'cert.pem'
        ) as process, socket.socket(type=socket.SOCK_DGRAM) as client:
            client.bind(('127.0.0.31', 0))
            client.setblocking(False)
            address = read_ready(process)
            loop = asyncio.get_running_loop()
            await loop.sock_sendto(client, bytes.fromhex(row['query_hex']), address)
            await asyncio.wait_for(ready.wait(), 3)
            await asyncio.sleep(.2)
            connection, = connections
            connection[0].close()
            reply, source = await asyncio.wait_for(loop.sock_recvfrom(client, 4096), 4)
            failed(reply, row)
            await asyncio.sleep(.1)
            if source != address or len(connections) != 1 or connection[1] != 'doq' or frames:
                raise ValueError('fresh connection retried, sent data or failed to negotiate DoQ')
            return dict(accepted=len(connections), peer_streams=len(frames), rcode=reply[3] & 15)
    finally:
        server.close()
        await asyncio.sleep(0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--replay', action='store_true')
    args = parser.parse_args()
    binary, directory = args.binary.resolve(), args.directory.resolve()
    base = json.loads((directory / 'map.json').read_bytes())
    if base['binary_sha256'] != sha(binary):
        raise ValueError('release binary differs')
    work = directory / 'cold'
    if not args.replay:
        from doq_cache_trials import require_isolated_namespace
        require_isolated_namespace()
        work.mkdir(mode=0o700)
    report = dict(binary_sha256=sha(binary), map_sha256=sha(directory / 'map.json'),
                  collector_sha256=sha(Path(__file__)), trials=[])
    llvm = llvm_tools()
    for n in range(2):
        raw = work / f'cold-{n}.profraw'
        log = raw.with_suffix('.json')
        if not args.replay:
            with tempfile.TemporaryDirectory(dir=work) as temporary:
                outcome = asyncio.run(observe(binary, Path(temporary), raw))
                log.write_text(json.dumps(dict(profile_sha256=sha(raw), outcome=outcome)))
        row = json.loads(log.read_bytes())
        if row['profile_sha256'] != sha(raw):
            raise ValueError('cold DoQ profile differs')
        row['counts'] = matrix.branches(raw, binary, llvm, base['sites'])
        report['trials'].append({'stream-cold': row})
    target = directory / 'cold.json'
    if args.replay:
        if report != json.loads(target.read_bytes()):
            raise ValueError('cold DoQ replay differs')
    else:
        target.write_text(json.dumps(report, separators=(',', ':')) + '\n')


if __name__ == '__main__':
    main()
