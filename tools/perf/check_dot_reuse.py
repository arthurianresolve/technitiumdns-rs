"""S03-EGRESS-001 / S05-FAILURE-001. Use real cache misses to measure TLS reuse."""
import json
import socket
import tempfile
import time

from profile_forwarding_tls import Peer, query_wire, read_ready, exchange
from pathlib import Path
import subprocess
import sys


def profile(binary):
    harness = Path(__file__).with_name('profile_forwarding_tls.py')
    output = subprocess.check_output(
        [sys.executable, '-B', str(harness), '--binary', binary, '--questions', '64', '--runs', '3'],
        text=True, timeout=50)
    provenance, *runs = map(json.loads, output.splitlines())
    print(provenance, flush=True)
    if len(runs) != 3:
        raise ValueError('incomplete DoT profile')
    for row in runs:
        print({k: v for k, v in row.items() if not isinstance(v, list)}, flush=True)
        if (row['upstream_queries'] != 65 or len(row['cold_us']) != 64 or len(row['warm_us']) != 64
                or row['tls_handshakes_after_cold'] != row['tls_handshakes_after_warm']):
            raise ValueError('unexpected upstream count or warm connection')
    return [row['tls_handshakes_after_cold'] for row in runs]


def lifecycle(binary, root):
    cert, key = root / 'peer.pem', root / 'key.pem'
    subprocess.run([
        'openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
        '-subj', '/CN=peer.lab.example.com', '-addext', 'subjectAltName=DNS:peer.lab.example.com',
        '-addext', 'basicConstraints=critical,CA:FALSE', '-addext', 'extendedKeyUsage=serverAuth',
        '-keyout', str(key), '-out', str(cert),
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    peer = Peer(cert, key)
    try:
        port = peer.address[1]
        groups = {'127.0.0.31': 'a', '127.0.0.32': 'b'}
        config = {
            'networkGroupMap': {ip + '/32': name for ip, name in groups.items()},
            'forwarders': [{'name': 'peer', 'forwarderProtocol': 'Tls', 'dnssecValidation': False,
                            'forwarderAddresses': [f'tls://peer.lab.example.com:{port} (127.0.0.1:{port})']}],
            'groups': [{'name': name, 'forwardings': [{'domains': ['profile.example'],
                                                       'forwarders': ['peer']}]} for name in groups.values()],
        }
        path = root / 'config.json'
        path.write_text(json.dumps(config))
        process = subprocess.Popen(
            [binary, '--admin-listen', '127.0.0.1:0', '--dns-listen', '127.0.0.1:0',
             '--forwarding-config', str(path), '--forwarding-ca', str(cert)],
            stdout=subprocess.PIPE)
        try:
            listener = read_ready(process)

            def ask(ip, index, connections):
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                    client.bind((ip, 0))
                    client.settimeout(3)
                    exchange(client, listener, query_wire(index))
                if peer.handshakes != connections:
                    raise ValueError(f'query {index} via {ip}: expected {connections} TLS connections')

            a, b = groups
            ask(a, 1, 1)
            ask(b, 1, 2)
            ask(a, 2, 2)
            ask(b, 2, 2)
            time.sleep(10.25)
            ask(a, 3, 3)
            ask(a, 1, 3)
        finally:
            process.terminate()
            try:
                process.wait(timeout=4)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
    finally:
        peer.close()
    if peer.queries != 5 or peer.errors:
        raise ValueError(f'peer queries={peer.queries}, errors={peer.errors}')
    print('Two views, separate streams, reuse within each view, idle expiry and warm hit passed.')
    return dict(views=2, verified_replies=6, upstream_queries=peer.queries, tls_handshakes=peer.handshakes)


if __name__ == '__main__':
    binary, = sys.argv[1:]
    if profile(binary) != [1] * 3:
        raise ValueError('expected one handshake per sequential batch')
    with tempfile.TemporaryDirectory() as work:
        lifecycle(binary, Path(work))
