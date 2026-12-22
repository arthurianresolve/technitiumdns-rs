#!/usr/bin/env python3
"""Synthetic TLS 1.2 and classical TLS 1.3 peers for one S03 policy case."""

import socket
import ssl
import sys


def main(cert, key):
    contexts = []
    for mode, version in (('tls12', ssl.TLSVersion.TLSv1_2),
                          ('classical13', ssl.TLSVersion.TLSv1_3)):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = version
        context.maximum_version = version
        context.load_cert_chain(cert, key)
        context.set_alpn_protocols(['dot'])
        if mode == 'classical13':
            context.set_ecdh_curve('X25519')
        contexts.append((mode, context))
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(('127.0.0.1', 54100))
        listener.listen(2)
        listener.settimeout(4)
        print('ready', flush=True)
        for mode, context in contexts:
            client, _ = listener.accept()
            try:
                with context.wrap_socket(client, server_side=True) as secure:
                    print(f'{mode} accepted {secure.version()} {secure.selected_alpn_protocol()}', flush=True)
            except ssl.SSLError:
                print(f'{mode} rejected incompatible handshake', flush=True)


if __name__ == '__main__':
    main(*sys.argv[1:])
