"""Synthetic DoQ and HTTP/3 peer for the optional S03 release capture."""

import asyncio

from aioquic.asyncio import QuicConnectionProtocol, connect
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ConnectionTerminated, ProtocolNegotiated, StreamDataReceived, StreamReset


class Peer(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.h3 = None
        self.result = asyncio.get_running_loop().create_future()
        self.body = bytearray()
        self.status = None

    def quic_event_received(self, event):
        if self.result.done():
            return
        if isinstance(event, ProtocolNegotiated) and event.alpn_protocol == 'h3':
            self.h3 = H3Connection(self._quic)
        elif isinstance(event, ConnectionTerminated):
            self.result.set_result(['close', event.error_code, event.reason_phrase])
        elif isinstance(event, StreamReset):
            self.result.set_result(['reset', event.error_code])
        elif self.h3:
            for item in self.h3.handle_event(event):
                if isinstance(item, HeadersReceived):
                    self.status = int(dict(item.headers)[b':status'])
                elif isinstance(item, DataReceived):
                    self.body.extend(item.data)
            # A trailing unknown HTTP/3 frame can carry FIN after the DATA event.
            if isinstance(event, StreamDataReceived) and event.stream_id == 0 and event.end_stream:
                self.result.set_result(['h3', self.status, self.body.hex()])
        elif isinstance(event, StreamDataReceived):
            self.body.extend(event.data)
            if event.end_stream:
                self.result.set_result(['doq', self.body.hex()])

    def send(self, alpn, variant, query):
        stream = self._quic.get_next_available_stream_id()
        if alpn == 'doq':
            payload = b'\0\0' + query[2:]
            if variant == 'short':
                payload = payload[:11]
            if variant == 'id':
                payload = query
            if variant == 'ignore':
                payload = payload[:2] + b'\x81' + payload[3:]
            length = len(payload) + int(variant == 'length')
            frame = length.to_bytes(2, 'big') + payload
            self._quic.send_stream_data(stream, frame[:1] if variant == 'prefix' else frame, end_stream=True)
        else:
            headers = [(b':method', b'POST'), (b':scheme', b'https'), (b':authority', b's03.invalid'),
                       (b':path', b'/dns-query'), (b'content-type', b'application/dns-message')]
            if variant in ('post', 'mismatch'):
                headers.append((b'content-length', str(len(query) + int(variant == 'mismatch')).encode()))
            self.h3.send_headers(stream, headers)
            self.h3.send_data(stream, query.ljust(4097, b'\0') if variant == 'large' else query,
                              end_stream=True)
        self.transmit()


async def exchange(alpn, variant, query):
    config = QuicConfiguration(is_client=True, alpn_protocols=[alpn], server_name='s03.invalid',
                               cafile='cert')
    if variant == 'alpn':
        config.alpn_protocols = ['h3']
        try:
            async with connect('127.0.0.1', 54053, configuration=config, create_protocol=Peer):
                raise ValueError('unexpected HTTP/3 negotiation on DoQ')
        except ConnectionError:
            return ['no common ALPN']
    async with connect('127.0.0.1', 54053, configuration=config, create_protocol=Peer) as peer:
        if variant == 'idle':
            return ['idle']
        peer.send(alpn, variant, query)
        return await asyncio.wait_for(peer.result, 4)
