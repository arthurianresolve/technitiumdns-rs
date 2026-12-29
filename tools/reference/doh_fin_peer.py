"""Development-only HTTP/2 peer with a witnessed, TCP-only write-half close."""

from contextlib import contextmanager
import queue
import socket
import ssl
import threading
import time

import dns.flags
import dns.message
import dns.rrset
from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import DataReceived, PingAckReceived, RequestReceived, StreamEnded


class Request:
    def __init__(self, connection, stream, query, commands):
        self.connection = connection
        self.stream = stream
        self.query = query
        self.commands = commands

    def answer(self, address='192.0.2.45', *, complete=True):
        response = dns.message.make_response(self.query)
        response.flags |= dns.flags.RA
        response.use_edns(edns=-1)
        response.answer.append(dns.rrset.from_text(self.query.question[0].name, 60, 'IN', 'A', address))
        witnessed = threading.Event()
        self.commands.put(('answer', self.stream, response.to_wire(), complete, witnessed))
        assert witnessed.wait(3), 'HTTP/2 response/PING witness timed out'

    def fin(self):
        acknowledged = threading.Event()
        self.commands.put(('fin', acknowledged))
        assert acknowledged.wait(3), 'TCP write-half shutdown was not acknowledged'


class Peer:
    def __init__(self, directory, protocol, *, dnssec_ok=False):
        self.dnssec_ok = dnssec_ok
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version = self.context.maximum_version = getattr(ssl.TLSVersion, protocol)
        self.context.load_cert_chain(directory / 'leaf.pem', directory / 'leaf.key')
        self.context.set_alpn_protocols(['h2'])
        self.incoming = queue.Queue()
        self.requests = []
        self.handshakes = []
        self.closes = []
        self.witnesses = []
        self.errors = []
        self.active = set()
        self.accepted = 0
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.workers = []
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(('127.0.0.12', 8854))
        self.listener.listen()
        self.listener.settimeout(.05)

    def serve(self):
        while not self.stop.is_set():
            try:
                connection, remote = self.listener.accept()
            except socket.timeout:
                continue
            with self.lock:
                self.accepted += 1
                ordinal = self.accepted
                self.active.add(ordinal)
            worker = threading.Thread(target=self.handle, args=(connection, remote, ordinal), daemon=True)
            self.workers.append(worker)
            worker.start()

    def handle(self, tcp, remote, ordinal):
        owner = tcp.dup()
        tls = None
        try:
            tcp.settimeout(3)
            tls = self.context.wrap_socket(tcp, server_side=True)
            assert remote[0] == '127.0.0.1'
            assert tls.selected_alpn_protocol() == 'h2'
            self.handshakes.append(dict(connection=ordinal, version=tls.version(), resumed=tls.session_reused))
            h2 = H2Connection(H2Configuration(client_side=False, header_encoding='ascii'))
            h2.initiate_connection()
            tls.sendall(h2.data_to_send())
            tls.settimeout(.02)
            commands = queue.Queue()
            headers, bodies, pings = {}, {}, {}
            while not self.stop.is_set():
                try:
                    command = commands.get_nowait()
                except queue.Empty:
                    command = None
                if command is not None:
                    if command[0] == 'fin':
                        owner.shutdown(socket.SHUT_WR)
                        self.closes.append(dict(connection=ordinal, operation='shutdown-write', tls_close_notify=False))
                        command[1].set()
                        tls.close()
                        tls = None
                        owner.settimeout(.05)
                        while not self.stop.is_set():
                            try:
                                if not owner.recv(16384):
                                    return
                            except socket.timeout:
                                continue
                            except ConnectionResetError:
                                return
                        return
                    _, stream, wire, complete, witnessed = command
                    h2.send_headers(stream, [(':status', '200'), ('content-type', 'application/dns-message')])
                    h2.send_data(stream, wire, end_stream=complete)
                    if complete:
                        tls.sendall(h2.data_to_send())
                        witnessed.set()
                    else:
                        token = stream.to_bytes(8, 'big')
                        pings[token] = (witnessed, len(wire), stream)
                        h2.ping(token)
                        tls.sendall(h2.data_to_send())
                try:
                    data = tls.recv(16384)
                except socket.timeout:
                    continue
                if not data:
                    return
                for event in h2.receive_data(data):
                    if isinstance(event, PingAckReceived):
                        witnessed, size, stream = pings.pop(event.ping_data)
                        self.witnesses.append(dict(connection=ordinal, stream=stream, data_bytes=size,
                                                   end_stream=False, ping_ack=True))
                        witnessed.set()
                    elif isinstance(event, RequestReceived):
                        headers[event.stream_id] = dict(event.headers)
                        bodies[event.stream_id] = bytearray()
                    elif isinstance(event, DataReceived):
                        bodies[event.stream_id].extend(event.data)
                        assert len(bodies[event.stream_id]) <= 4096
                        h2.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                    elif isinstance(event, StreamEnded):
                        head = headers.pop(event.stream_id)
                        wire = bytes(bodies.pop(event.stream_id))
                        assert head[':method'] == 'POST' and head[':path'] == '/dns-query'
                        assert head['content-type'] == head['accept'] == 'application/dns-message'
                        assert int(head['content-length']) == len(wire)
                        query = dns.message.from_wire(wire)
                        assert len(query.question) == 1 and query.question[0].rdtype == 1
                        assert query.question[0].rdclass == 1 and query.flags == dns.flags.RD
                        dnssec_ok = bool(query.ednsflags & dns.flags.DO)
                        assert self.dnssec_ok is None or dnssec_ok is self.dnssec_ok
                        name = query.question[0].name.to_text()
                        assert name in {'prime.fin.example.', 'held.fin.example.', 'recovery.fin.example.'}
                        self.requests.append(dict(connection=ordinal, name=name, id=query.id, remote=remote[0],
                                                  flags=query.flags, dnssec_ok=dnssec_ok, udp_payload=query.payload,
                                                  edns=query.edns, question_type=query.question[0].rdtype,
                                                  question_class=query.question[0].rdclass,
                                                  method=head[':method'], path=head[':path'],
                                                  authority=head[':authority'], body_bytes=len(wire),
                                                  declared_length=int(head['content-length']), alpn='h2'))
                        self.incoming.put(Request(ordinal, event.stream_id, query, commands))
                output = h2.data_to_send()
                if output:
                    tls.sendall(output)
        except Exception as error:
            self.errors.append(f'{type(error).__name__}: {error}')
        finally:
            if tls is not None:
                tls.close()
            owner.close()
            with self.lock:
                self.active.remove(ordinal)

    def receive(self, name):
        request = self.incoming.get(timeout=4)
        assert request.query.question[0].name.to_text() == name
        return request

    def quiet(self, duration=.15):
        try:
            extra = self.incoming.get(timeout=duration)
        except queue.Empty:
            return
        raise AssertionError(f'unexpected POST: {extra.query.question}')

    def quiescent(self):
        deadline = time.monotonic() + 4
        while self.active and time.monotonic() < deadline:
            time.sleep(.01)
        assert not self.active, f'peer retained owners: {self.active}'
        assert not self.errors, self.errors


@contextmanager
def peer(directory, protocol, *, dnssec_ok=False):
    instance = Peer(directory, protocol, dnssec_ok=dnssec_ok)
    worker = threading.Thread(target=instance.serve, daemon=True)
    worker.start()
    try:
        yield instance
    finally:
        instance.stop.set()
        worker.join(timeout=5)
        instance.listener.close()
        for connection in instance.workers:
            connection.join(timeout=5)
            assert not connection.is_alive(), 'HTTP/2 peer retained a worker'
        assert not worker.is_alive(), 'HTTP/2 listener did not stop'
