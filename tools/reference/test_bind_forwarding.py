import socket
import unittest
from unittest.mock import patch

from check_bind_parent_ds import tcp_exchange


class BindTcpFramingTests(unittest.TestCase):
    def exchange(self, reply):
        client, server = socket.socketpair()
        with client, server, patch('socket.create_connection', return_value=client):
            server.sendall(reply)
            server.shutdown(socket.SHUT_WR)
            return tcp_exchange(('::1', 15354), b'query')

    def test_fragment_at_eof(self):
        for wire in (b'', b'\x00', b'\x00\x02a'):
            with self.subTest(wire=wire), self.assertRaises(EOFError):
                self.exchange(wire)

    def test_complete_frame(self):
        self.assertEqual(self.exchange(b'\x00\x02ab'), b'ab')
