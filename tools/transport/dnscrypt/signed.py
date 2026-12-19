"""Private Ed25519 root, independent signatures, two isolated resolver views."""
import base64
import json
from pathlib import Path
import socket
import struct
import sys
import subprocess as sp
from chain import issue
import tempfile
from interop import address, process


def exact(sock, length):
    data = b""
    while len(data) < length:
        part = sock.recv(length - len(data))
        if not part:
            raise EOFError
        data += part
    return data


def query(addr, source, name, tcp, cd, ident, edns=True):
    q = struct.pack("!6HB", ident, 0x110 if cd else 0x100, 1, 0, 0, int(edns), len(name))
    q += name + bytes.fromhex("000001000100002904d0000080000000")
    if not edns:
        q = q[:-11]
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
        sock.settimeout(5)
        sock.bind((source, 0))
        sock.connect(addr)
        if tcp:
            sock.sendall(len(q).to_bytes(2) + q)
            a = exact(sock, int.from_bytes(exact(sock, 2), "big"))
        else:
            sock.send(q)
            a = sock.recv(4096)
    assert a[:2] == q[:2] and a[2] & 128
    return a[3] & 15, bool(a[3] & 32), int.from_bytes(a[6:8], "big"), a


def peer_query(source, transport, question, rrtype, validate):
    # The native recursive cache requests signatures in both views. Only
    # local validation sets CD on the upstream query, including on TC retry.
    cd = str(validate).lower()
    return f"{source} {transport} {question} {rrtype} {cd} true"


def matrix(daemon, peer, suite, mode, family):
    if family == 6:
        with socket.socket(socket.AF_INET6) as s:
            s.bind(("::1", 0))
            remote = f"[::1]:{s.getsockname()[1]}"
        source = "::1"
    else:
        source, remote = "127.0.0.22", address()
    with tempfile.TemporaryDirectory() as work, process(peer, suite, remote, mode) as upstream:
        key, stamp = upstream.stdout.readline().split()
        anchor = list(base64.b64decode(key, validate=True))
        assert len(anchor) == 32
        views = []
        for i in [1, 2]:
            target = dict(mode="dnscrypt", stamp=stamp, validate=i == 1, fixture_key=anchor, source=source)
            views.append(dict(clients=f"127.0.0.{i}/32", default=target))
        config = Path(work) / "resolver.json"
        config.write_text(json.dumps(dict(views=views)))
        local = address()
        public = issue(Path(work), Path(sys.argv[3]), "local", local)
        with process(daemon, "--dnscrypt-listen", local, "--dnscrypt-stamp", public,
                     "--dnscrypt-bundle", Path(work) / "local", "--admin-listen", "127.0.0.1:0", "--dns-listen", "127.0.0.1:0",
                     "--resolver-config", config) as d:
            assert d.stdout.readline().startswith("admin listening")
            lines = [d.stdout.readline(), d.stdout.readline()]
            addr = ("127.0.0.1", int(next(line for line in lines if "DNSCrypt" not in line).split(":")[-1]))
            assert any("DNSCrypt listening" in line for line in lines)
            expected = []
            count = 0
            for name in (b"good", b"bogus"):
                for view in (1, 2, 1):
                    for tcp, cd in [(False, False), (True, False), (False, True), (True, False)]:
                        count += 1
                        status, ad, n, data = query(addr, f"127.0.0.{view}", name, tcp, cd, count)
                        bogus = name == b"bogus"
                        failed = view == 1 and bogus and not cd
                        assert status == (2 if failed else 0), (name, view, cd, status)
                        assert ad == (view == 1 and not bogus), (name, view, cd, ad)
                        if failed:
                            assert n == 0 and data.endswith(bytes.fromhex("000f001d0006") + b"Attack detected! bogus A IN"), data.hex()
                        else:
                            assert n and bytes([192, 0, 2, 10 if bogus else 9]) in data
                    status, ad, n, data = query(addr, f"127.0.0.{view}", name, False, False, count+100, False)
                    count += 1
                    assert not ad and status == (2 if failed else 0) and n == int(not failed)
                    assert data[10:12] == b"\0\0"
                for question, rrtype, validate in [(name.decode()+".",1,True), (".",48,True),
                                                   (name.decode()+".",1,False)]:
                    for transport in (["udp", "tcp"] if mode == "retry" else ["udp"]):
                        expected.append(peer_query(source, transport, question, rrtype, validate))
            sp.run([peer, "large", public], check=True, timeout=10)
            count += 2
            for question, rrtype in [("large.", 1), (".", 48)]:
                for transport in (["udp", "tcp"] if mode == "retry" else ["udp"]):
                    expected.append(peer_query(source, transport, question, rrtype, True))
            upstream.stdin.close()
            upstream.wait(timeout=5)
            observed = upstream.stdout.read().splitlines()
            assert observed == expected, (observed, expected)
            print(suite, mode, family, count, "responses", len(observed), "peer observations")


if __name__ == "__main__":
    for construction in ("chacha", "salsa"):
        for path in ("udp", "retry"):
            for version in (4, 6):
                matrix(sys.argv[1], sys.argv[2], construction, path, version)
