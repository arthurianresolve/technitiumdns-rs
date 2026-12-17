"""S09-DC-001 and S14-DC-001. Use only disposable local identities."""
import http.client
import json
from pathlib import Path
import secrets
import socket
import subprocess as sp
import sys
import tempfile
import time

from chain import PROVIDER, issue
from interop import address, process


def verify(bins, root):
    key = bins / "tdns-dnscrypt-key"
    listen, admin = address(), address()
    stamp = issue(root, key, "bundle", listen)
    bundle, access = root / "bundle", root / "access"
    first = bundle.read_bytes()
    reader, operator = (secrets.token_hex(32) for _ in range(2))
    args = [bins / "tdnsd", "--admin-listen", admin, "--dnscrypt-listen", listen,
            "--dnscrypt-bundle", bundle, "--dnscrypt-stamp", stamp]

    def request(path, status, token=None, method="GET", **headers):
        if token:
            headers["Authorization"] = "Bearer " + token
        conn = http.client.HTTPConnection(admin, timeout=3)
        try:
            conn.request(method, "/dnscrypt" + path, headers=headers)
            res = conn.getresponse()
            assert res.status == status, (path, status, res.status)
            body = res.read().decode()
            assert reader not in body and operator not in body
            if status != 404:
                assert res.getheader("Cache-Control") == "no-store"
                assert "frame-ancestors 'none'" in res.getheader("Content-Security-Policy")
            return body
        finally:
            conn.close()

    def schedule(serials, token=reader):
        data = json.loads(request("/status", 200, token))
        assert set(data) == {"stamp", "certificates", "canReload"}
        assert data["stamp"] == stamp and data["canReload"] == (token == operator)
        assert [c["serial"] for c in data["certificates"]] == serials
        assert all(set(c) == {"suite", "serial", "start", "end"} for c in data["certificates"])

    def advertised(record):
        labels = b"".join(bytes([len(s)]) + s.encode() for s in PROVIDER.split("."))
        q = bytes.fromhex("123401000001000000000000") + labels + bytes.fromhex("0000100001")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(0.5)
            sock.sendto(q, ("127.0.0.1", int(listen.split(":")[1])))
            try:
                reply = sock.recv(4096)
            except TimeoutError:
                assert record is None
            else:
                assert record and reply[:2] == q[:2] and reply[6:8] == b"\0\1"
                assert reply.endswith(b"\x7c" + record[:124])

    with process(*args) as d:
        assert d.stdout.readline().startswith("admin listening")
        request("", 404)
    args.extend(["--dnscrypt-admin", access])
    for mode, second in [(0o644, operator), (0o600, reader), (0o600, "x"*64)]:
        access.write_text(reader + "\n" + second + "\n")
        access.chmod(mode)
        trial = sp.run(args, timeout=4, capture_output=True, text=True)
        assert trial.returncode and "private two-token" in trial.stderr
    access.write_text(reader + "\n" + operator + "\n")
    with process(*args) as d:
        assert d.stdout.readline().startswith("admin listening")
        assert '/dnscrypt/app.js' in request("", 200)
        assert "canReload" in request("/app.js", 200)
        request("/status", 401)
        request("/status", 401, secrets.token_hex(32))
        request("/status", 400, reader, Host="other.invalid")
        request("/reload", 400, operator, "POST", Origin="https://other.invalid")
        request("/reload", 403, reader, "POST")
        request("/reload", 404, operator)
        schedule([1])
        bundle.write_bytes(b"bad")
        request("/reload", 409, operator, "POST")
        schedule([1])
        advertised(first)
        now = int(time.time())
        sp.run([key, "issue", root / "bundle.seed", root / "next", "2",
                str(now-1), str(now+4)], check=True)
        second = (root / "next").read_bytes()
        for contents, serials in [(first + second, [1, 2]), (second, [2])]:
            bundle.write_bytes(contents)
            assert json.loads(request("/reload", 200, operator, "POST")) == {"applied": True}
            schedule(serials, operator)
            advertised(second)
        d.terminate()
        audit = d.communicate(timeout=4)[1]
        assert "role=reader action=reload result=denied" in audit
        assert "keeping previous bundle source=operator" in audit
        assert audit.count("source=operator schedule=") == 2
        assert all(t not in audit for t in (reader, operator, stamp))
    with process(*args) as d:
        assert d.stdout.readline().startswith("admin listening")
        schedule([2])
        advertised(second)
        assert "certificate expired" in d.stderr.readline()
        schedule([])
        advertised(None)
        bundle.write_bytes(first)
        request("/reload", 200, operator, "POST")
        schedule([1])
        advertised(first)
    print("S09-DC-001 S14-DC-001 passed")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        verify(Path(sys.argv[1]), Path(work))
