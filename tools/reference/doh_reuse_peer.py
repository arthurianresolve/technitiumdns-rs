"""Development-only authenticated HTTP/2 peer for the MI-003 comparison."""

import asyncio
from contextlib import contextmanager
import ssl
import threading
import time

import dns.flags
import dns.message
import dns.rrset
from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import DataReceived, RequestReceived, StreamEnded


class Peer:
    def __init__(self, directory):
        self.directory = directory
        self.connections = 0
        self.handshakes = []
        self.active = set()
        self.requests = []
        self.errors = []
        self.ready = threading.Event()

    async def accept(self, reader, writer):
        self.connections += 1
        ordinal = self.connections
        self.active.add(ordinal)
        try:
            tls = writer.get_extra_info('ssl_object')
            assert tls.selected_alpn_protocol() == 'h2'
            self.handshakes.append(dict(connection=ordinal, version=tls.version(), resumed=tls.session_reused))
            remote = writer.get_extra_info('peername')[0]
            assert remote.startswith('127.')
            connection = H2Connection(H2Configuration(client_side=False, header_encoding='ascii'))
            connection.initiate_connection()
            writer.write(connection.data_to_send())
            await writer.drain()
            headers, bodies = {}, {}
            while data := await reader.read(16384):
                for event in connection.receive_data(data):
                    if isinstance(event, RequestReceived):
                        headers[event.stream_id] = dict(event.headers)
                        bodies[event.stream_id] = bytearray()
                    elif isinstance(event, DataReceived):
                        bodies[event.stream_id].extend(event.data)
                        assert len(bodies[event.stream_id]) <= 4096
                        connection.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                    elif isinstance(event, StreamEnded):
                        head = headers.pop(event.stream_id)
                        wire = bytes(bodies.pop(event.stream_id))
                        assert head[':method'] == 'POST' and head[':path'] == '/dns-query'
                        assert head['content-type'] == head['accept'] == 'application/dns-message'
                        assert int(head['content-length']) == len(wire)
                        query = dns.message.from_wire(wire)
                        assert len(query.question) == 1 and query.question[0].rdtype == 1
                        assert query.question[0].rdclass == 1 and query.flags == dns.flags.RD
                        assert not query.ednsflags & dns.flags.DO
                        name = query.question[0].name.to_text()
                        assert name in {f'{label}.reuse.example.' for label in ('one-a', 'one-b', 'two-a', 'two-b')}
                        self.requests.append(dict(connection=ordinal, name=name, remote=remote,
                                                  method=head[':method'], path=head[':path'], alpn='h2',
                                                  flags=query.flags, dnssec_ok=False, udp_payload=query.payload,
                                                  question_type=query.question[0].rdtype, question_class=query.question[0].rdclass,
                                                  authority=head[':authority'], content_type=head['content-type'], accept=head['accept'],
                                                  body_bytes=len(wire), declared_length=int(head['content-length'])))
                        response = dns.message.make_response(query)
                        response.flags |= dns.flags.RA
                        response.use_edns(edns=-1)
                        response.answer.append(dns.rrset.from_text(name, 60, 'IN', 'A', '192.0.2.45'))
                        answer = response.to_wire()
                        connection.send_headers(event.stream_id, [(':status', '200'),
                                                ('content-type', 'application/dns-message'),
                                                ('content-length', str(len(answer)))])
                        connection.send_data(event.stream_id, answer, end_stream=True)
                writer.write(connection.data_to_send())
                await writer.drain()
        except Exception as error:
            self.errors.append(f'{type(error).__name__}: {error}')
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionError, ssl.SSLError):
                pass
            self.active.remove(ordinal)

    async def serve(self):
        self.loop = asyncio.get_running_loop()
        self.stop = self.loop.create_future()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.directory / 'leaf.pem', self.directory / 'leaf.key')
        context.set_alpn_protocols(['h2'])
        async with await asyncio.start_server(self.accept, '127.0.0.12', 8854, ssl=context):
            self.ready.set()
            await self.stop

    def quiescent(self):
        deadline = time.monotonic() + 3
        while self.active and time.monotonic() < deadline:
            time.sleep(.01)
        assert not self.active, f'peer retained TLS connections: {self.active}'
        assert not self.errors, self.errors


@contextmanager
def peer(directory):
    instance = Peer(directory)
    worker = threading.Thread(target=lambda: asyncio.run(instance.serve()), daemon=True)
    worker.start()
    assert instance.ready.wait(5), 'HTTP/2 peer startup timed out'
    try:
        yield instance
    finally:
        instance.loop.call_soon_threadsafe(instance.stop.set_result, None)
        worker.join(timeout=5)
        assert not worker.is_alive(), 'HTTP/2 peer shutdown timed out'
