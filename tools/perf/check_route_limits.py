"""Loopback S05-ADMISSION-001 and S05-FAILURE-001 with real tdnsd requests."""
import json
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager

from profile_forwarding_tls import query_wire, read_ready, receive_exact, reply_for, verify_reply

if not __debug__:
    raise RuntimeError("route verification requires enabled assertions")

LOCAL = '127.0.0.1'


@contextmanager
def daemon(binary, *args):
    with subprocess.Popen([binary, '--admin-listen', LOCAL + ':0', *args],
                          stdout=subprocess.PIPE) as proc:
        try:
            yield proc
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise
        if proc.returncode:
            raise RuntimeError(f"daemon shutdown failed: {proc.returncode}")


def fairness(binary):
    with socket.socket(type=socket.SOCK_DGRAM) as peer, socket.socket(type=socket.SOCK_DGRAM) as proxy:
        peer.bind((LOCAL, 0))
        peer.settimeout(2)
        proxy.settimeout(2)
        with daemon(binary, '--proxy-udp-listen', LOCAL + ':0', '--proxy-trust', LOCAL,
                    '--upstream-udp', f'{LOCAL}:{peer.getsockname()[1]}',
                    '--dns-slots-per-peer', '4', '--proxy-client-waiters', '1') as proc:
            assert proc.stdout.readline().startswith(b'admin listening on ')
            line = proc.stdout.readline()
            assert line.startswith(b'PROXY UDP listening on ')
            port = int(line.rsplit(b':', 1)[1])

            def send(client, index):
                header = (b'\r\n\r\n\0\r\nQUIT\n\x21\x12\0\x0c' + socket.inet_aton(client)
                          + socket.inet_aton(LOCAL) + struct.pack('!HH', 40000 + index, port))
                proxy.sendto(header + query_wire(index), (LOCAL, port))

            send('127.0.0.31', 1)
            first, origin = peer.recvfrom(4096)
            send('127.0.0.31', 2)
            send('127.0.0.32', 3)
            second, other = peer.recvfrom(4096)
            peer.sendto(reply_for(second), other)
            verify_reply(query_wire(3), proxy.recv(4096))
            assert not select.select([peer, proxy], [], [], 0.1)[0]
            peer.sendto(reply_for(first), origin)
            verify_reply(query_wire(1), proxy.recv(4096))
            send('127.0.0.31', 4)
            last, addr = peer.recvfrom(4096)
            peer.sendto(reply_for(last), addr)
            verify_reply(query_wire(4), proxy.recv(4096))
            assert not select.select([peer, proxy], [], [], 0.1)[0]
            print('proxy requests=4 replies=3 drops=1 peer_calls=3', flush=True)
            return dict(requests=4, replies=3, unanswered=1, peer_queries=3)


def frame(stream):
    size = int.from_bytes(receive_exact(stream, 2), 'big')
    return receive_exact(stream, size)


def answer(stream):
    data = reply_for(frame(stream))
    stream.sendall(len(data).to_bytes(2, 'big') + data)


def health(binary, folder, enabled):
    with socket.socket() as bad, socket.socket() as good, socket.socket(type=socket.SOCK_DGRAM) as client:
        for peer in (bad, good):
            peer.bind((LOCAL, 0))
            peer.listen()
            peer.settimeout(2)
        client.settimeout(2)
        config = {'networkGroupMap': {LOCAL + '/32': 'one'},
                  'forwarders': [{'name': 'both', 'forwarderProtocol': 'Tcp',
                                  'forwarderAddresses': [f'{LOCAL}:{p.getsockname()[1]}' for p in (bad, good)],
                                  'dnssecValidation': False}],
                  'groups': [{'name': 'one', 'forwardings': [
                      {'domains': ['profile.example'], 'forwarders': ['both']}]}]}
        path = folder / 'route.json'
        path.write_text(json.dumps(config))
        with daemon(binary, '--dns-listen', LOCAL + ':0', '--forwarding-config', str(path),
                    *(['--forwarder-health'] if enabled else [])) as proc:
            listener = read_ready(proc)
            for i in range(3):
                client.sendto(query_wire(i), listener)
                with bad.accept()[0] as failed:
                    frame(failed)
                time.sleep(0.03)
                with good.accept()[0] as sibling:
                    answer(sibling)
                verify_reply(query_wire(i), client.recv(4096))
            client.sendto(query_wire(3), listener)
            with good.accept()[0] as sibling:
                if not enabled:
                    with bad.accept()[0] as failed:
                        frame(failed)
                answer(sibling)
            verify_reply(query_wire(3), client.recv(4096))
            assert not select.select([bad, good], [], [], 0.1)[0]
            start = time.monotonic()
            client.sendto(query_wire(4), listener)
            with good.accept()[0] as sibling, bad.accept()[0] as recovered:
                frame(sibling)
                answer(recovered)
                verify_reply(query_wire(4), client.recv(4096))
            elapsed = time.monotonic() - start
            if enabled:
                assert elapsed >= 0.045
            print(f'health={enabled} replies=5 sibling_calls=5 failing_calls={3 if enabled else 4} '
                  f'recovery_calls=1 client_retries=0 recovery_ms={elapsed*1000:.2f}', flush=True)
            return dict(enabled=enabled, replies=5, sibling_calls=5, failing_calls=3 if enabled else 4,
                        recovery_calls=1, recovery_us=round(elapsed * 1_000_000))


if __name__ == '__main__':
    fairness(sys.argv[1])
    with tempfile.TemporaryDirectory() as root:
        for switch in (False, True):
            health(sys.argv[1], Path(root), switch)
