"""Development TCP framing relay for the frozen UDP signing peer."""

from contextlib import contextmanager
import socket
import socketserver
import struct
import threading

from compare_policy_lists import require


@contextmanager
def signing_peer_relay():
    counts = dict(queries=0, source='127.0.0.22', errors=[])
    lock = threading.Lock()

    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            try:
                require(self.client_address[0] == counts['source'], 'TCP source binding differs')
                self.connection.settimeout(4)
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
                    peer.bind((counts['source'], 0))
                    peer.connect(('127.0.0.12', 8854))
                    peer.settimeout(4)
                    while True:
                        prefix = self.rfile.read(2)
                        if prefix == b'':
                            return
                        require(len(prefix) == 2, 'TCP DNS prefix incomplete')
                        length, = struct.unpack('!H', prefix)
                        require(12 <= length <= 65535, 'TCP DNS request length invalid')
                        request = self.rfile.read(length)
                        require(len(request) == length, 'TCP DNS request incomplete')
                        require(peer.send(request) == length, 'UDP relay send incomplete')
                        response = peer.recv(65535)
                        require(len(response) >= 12 and response[:2] == request[:2],
                                'signing peer response correlation differs')
                        with lock:
                            counts['queries'] += 1
                        self.wfile.write(struct.pack('!H', len(response)) + response)
                        self.wfile.flush()
            except Exception as error:
                with lock:
                    counts['errors'].append(str(error))

    class Server(socketserver.ThreadingTCPServer):
        allow_reuse_address = True

    with Server(('127.0.0.12', 8855), Handler) as server:
        worker = threading.Thread(target=server.serve_forever, kwargs=dict(poll_interval=.01))
        worker.start()
        try:
            yield counts
        finally:
            server.shutdown()
            worker.join(timeout=4)
            require(not worker.is_alive(), 'TCP signing relay failed to stop')
