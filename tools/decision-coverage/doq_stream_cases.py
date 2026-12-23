"""Observe stream limits, framing and DNS reply correlation with a pinned aioquic peer."""
import asyncio
from contextlib import ExitStack
from importlib.metadata import version
import json
from pathlib import Path
import socket
from unittest.mock import patch

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import HandshakeCompleted, StreamDataReceived

from check_route_limits import daemon
from compare_policy_lists import require
from profile_forwarding_tls import read_ready, record_sections
from replay_resolver_service import OPT

ROOT = Path(__file__).resolve().parents[2]


def failed(reply, row):
    query = bytes.fromhex(row['query_hex'])
    records, authorities, options = record_sections(reply)
    require(reply[:2] == query[:2] and reply[2:12] == bytes.fromhex('81820001000000000001')
            and reply[12:len(query) - len(OPT)] == query[12:-len(OPT)]
            and not records and not authorities and len(options) == 1 and options[0].kind == 41,
            'expected correlated SERVFAIL with no answers')


async def run(binary, directory, case, env):
    require(version('aioquic') == '1.3.0', 'stream-limit fixture requires aioquic 1.3.0')
    source = ROOT / 'evidence/s05/resolver-doq-views-reference.json'
    rows = json.loads(source.read_bytes())['trial']['rows'][:2]
    config = json.loads((ROOT / 'evidence/s05/resolver-doq-views-inputs.json').read_bytes())
    route = directory / 'route.json'
    route.write_text(json.dumps(config['forwarding']))
    requests = []
    accepted = []
    first_handshake = asyncio.Event()
    members = {bytes.fromhex(row['peers'][0]['query_hex']): (i, row['peers'][0])
               for i, row in enumerate(rows)}
    class Peer(QuicConnectionProtocol):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.frames = {}
            self.index = len(accepted)
            if case == 'stream-prewrite' and self.index == 0:
                # The pinned fixture exposes its advertised initial stream credit here.
                limit = self._quic._local_max_streams_bidi
                limit.value = limit.sent = 0

        def quic_event_received(self, event):
            if isinstance(event, HandshakeCompleted):
                require(event.alpn_protocol == 'doq', 'unexpected ALPN')
                accepted.append(self)
                first_handshake.set()
            if isinstance(event, StreamDataReceived):
                frame = self.frames.setdefault(event.stream_id, bytearray())
                frame.extend(event.data)
                if event.end_stream:
                    del self.frames[event.stream_id]
                    require(int.from_bytes(frame[:2], 'big') == len(frame) - 2, 'invalid query length')
                    index, peer = members[bytes(frame[2:])]
                    requests.append([self.index, index])
                    if case == 'stream-postwrite':
                        self.close()
                        return
                    body = bytes.fromhex(peer['response_hex'])
                    if case == 'stream-short-dns':
                        body = body[:11]
                    if case == 'stream-wrong-id':
                        body = b'\x00\x01' + body[2:]
                    frame = len(body).to_bytes(2, 'big') + body
                    if case == 'stream-short-prefix':
                        frame = frame[:1]
                    if case == 'stream-length':
                        frame = frame[:-1]
                    self._quic.send_stream_data(event.stream_id, frame, end_stream=True)
                    self.transmit()

    settings = QuicConfiguration(is_client=False, alpn_protocols=['doq'])
    settings.load_cert_chain(directory / 'cert.pem', directory / 'key.pem')
    server = await serve('127.0.0.11', 53011, configuration=settings, create_protocol=Peer)
    with ExitStack() as stack:
        stack.callback(server.close)
        with patch.dict('os.environ', env):
            process = stack.enter_context(daemon(binary, '--dns-listen', '127.0.0.1:0',
                                                 '--forwarding-config', route, '--forwarder-doq-reuse',
                                                 '--forwarding-ca', directory / 'cert.pem'))
        addr = read_ready(process)
        loop = asyncio.get_running_loop()
        async def submit(row):
            with socket.socket(type=socket.SOCK_DGRAM) as client:
                client.bind(('127.0.0.31', 0))
                client.setblocking(False)
                await loop.sock_sendto(client, bytes.fromhex(row['query_hex']), addr)
                reply, remote = await asyncio.wait_for(loop.sock_recvfrom(client, 4096), 4)
                require(remote == addr, 'unexpected DNS source')
                return reply
        if case == 'stream-prewrite':
            first = asyncio.create_task(submit(rows[0]))
            await asyncio.wait_for(first_handshake.wait(), 2)
            second = asyncio.create_task(submit(rows[1]))
            await asyncio.sleep(.2)
            require(not (requests or first.done() or second.done()), 'stream credit was not held')
            accepted[0].close()
            rejected, answer = await asyncio.gather(first, second)
            failed(rejected, rows[0])
            require(answer.hex() == rows[1]['response_hex'], 'replacement stream reply changed')
            expected = [[1, 1]]
            codes = [2, 0]
        else:
            reply = await submit(rows[0])
            if case == 'stream-valid':
                require(reply.hex() == rows[0]['response_hex'], 'valid frame changed')
                codes = [0]
            else:
                failed(reply, rows[0])
                codes = [2]
            expected = [[0, 0]]
        await asyncio.sleep(.1)
        require(requests == expected and len(accepted) == (2 if case == 'stream-prewrite' else 1),
                'unobserved, duplicated or misdirected peer work')
    await asyncio.sleep(0)
    return dict(exit=0, ready=True, accepted=len(accepted), peer_queries=requests, rcodes=codes)
