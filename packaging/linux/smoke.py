#!/usr/bin/env python3
"""Exercise the Linux test archive in a disposable, unprivileged install root."""

import argparse
from contextlib import contextmanager
import hashlib
import http.client
import json
import os
from pathlib import Path
import selectors
import socket
import struct
import subprocess
import tarfile
import tempfile
import time


CASE = "S14-PACKAGE-001"
LOOPBACK = "127.0.0.1"
TIMEOUT = 5
ORIGIN = "lab.example.com."
OWNER = f"www.{ORIGIN}"
ADDRESS = "192.0.2.42"
QNAME = b"\x03www\x03lab\x07example\x03com\0"
QUESTION = QNAME + struct.pack("!HH", 1, 1)


def install(archive, directory):
    with tarfile.open(archive, "r:gz") as bundle:
        bundle.extractall(directory, filter="data")
    roots = list(directory.iterdir())
    if len(roots) != 1 or not (roots[0] / "bin/tdnsd").is_file():
        raise ValueError(f"expected one daemon bundle in {archive}")
    return roots[0]


def activate(current, release):
    staged = current.with_suffix(".next")
    staged.symlink_to(release, target_is_directory=True)
    staged.replace(current)


def snapshot(paths):
    files = {}
    for path in paths:
        target = os.readlink(path) if path.is_symlink() else None
        digest = hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None
        files[path] = (target, digest)
    return files


def host_state():
    return snapshot([Path("/etc/resolv.conf"), Path("/etc/ssl/certs/ca-certificates.crt"),
                     *Path("/etc/systemd/resolved.conf.d").glob("*.conf")])


def expect(actual, expected, what):
    if actual != expected:
        raise RuntimeError(f"{what}: expected {expected!r}, got {actual!r}")


def wait_ready(child):
    lines = b""
    until = time.monotonic() + TIMEOUT
    with selectors.DefaultSelector() as selector:
        selector.register(child.stdout, selectors.EVENT_READ)
        while time.monotonic() < until and selector.select(max(0, until - time.monotonic())):
            chunk = os.read(child.stdout.fileno(), 4096)
            if not chunk:
                break
            lines += chunk
            if b"\nDNS listening on " in lines and lines.endswith(b"\n"):
                ports = []
                for label in (b"admin listening on ", b"DNS listening on "):
                    address = next(line.removeprefix(label) for line in lines.splitlines()
                                   if line.startswith(label))
                    ip, port = address.decode().split(":")
                    expect(ip, LOOPBACK, "listener IP")
                    ports.append(int(port))
                return ports
    raise RuntimeError(f"daemon never became ready: {lines!r}")


@contextmanager
def run(command, directory):
    with tempfile.TemporaryFile() as log:
        child = subprocess.Popen(command, cwd=directory, stdout=subprocess.PIPE, stderr=log)
        try:
            yield wait_ready(child)
        except Exception as error:
            log.seek(0)
            raise RuntimeError(f"{error}\n{log.read().decode(errors='replace')}") from error
        finally:
            if child.poll() is None:
                child.terminate()
            try:
                child.wait(timeout=TIMEOUT)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
                raise
            finally:
                child.stdout.close()
        expect(child.returncode, 0, "shutdown exit status")


def check_reply(wire, ident):
    response_id, flags, questions, answers, authority, extra = struct.unpack_from("!6H", wire)
    expect(response_id, ident, "DNS ID")
    expect(flags, 0x8400, "authoritative DNS flags")
    expect((questions, answers, authority, extra), (1, 1, 0, 0), "DNS section counts")
    expect(wire[12:12 + len(QUESTION)], QUESTION, "DNS question")
    answer = wire[12 + len(QUESTION):]
    owner = b"\xc0\x0c" if answer.startswith(b"\xc0\x0c") else QNAME
    expect(answer, owner + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(ADDRESS), "DNS A record")


def check_service(admin, dns):
    ready = http.client.HTTPConnection(LOOPBACK, admin, timeout=TIMEOUT)
    try:
        ready.request("GET", "/healthz")
        reply = ready.getresponse()
        expect((reply.status, reply.read()), (200, b"ok\n"), "health response")
    finally:
        ready.close()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.settimeout(TIMEOUT)
        udp.connect((LOOPBACK, dns))
        udp.send(struct.pack("!6H", 101, 0, 1, 0, 0, 0) + QUESTION)
        check_reply(udp.recv(512), 101)
    with socket.create_connection((LOOPBACK, dns), timeout=TIMEOUT) as tcp:
        wire = struct.pack("!6H", 102, 0, 1, 0, 0, 0) + QUESTION
        tcp.sendall(struct.pack("!H", len(wire)) + wire)
        with tcp.makefile("rb") as stream:
            size, = struct.unpack("!H", stream.read(2))
            check_reply(stream.read(size), 102)


def expect_bind_failure(command, root, listener):
    result = subprocess.run(command, cwd=root, capture_output=True, timeout=TIMEOUT)
    if result.returncode == 0 or result.stdout or b"Address already in use" not in result.stderr:
        raise RuntimeError(f"occupied {listener} port did not fail before readiness: {result}")


def smoke(baseline, candidate, root):
    before_host = host_state()
    previous = install(baseline, root / "previous")
    replacement = install(candidate, root / "candidate")
    current = root / "current"
    state = root / "state"
    state.mkdir()
    config = root / "zones.json"
    config.write_text(json.dumps({"generation": 1, "zones": [{
        "origin": ORIGIN, "serial": 1, "primary": f"ns.{ORIGIN}", "records": [
            {"name": f"ns.{ORIGIN}", "type": "A", "value": "192.0.2.1", "ttl": 60},
            {"name": OWNER, "type": "A", "value": ADDRESS, "ttl": 60},
        ],
    }]}))

    def command(admin=0, dns=0):
        return [current / "bin/tdnsd", "--admin-listen", f"{LOOPBACK}:{admin}",
                "--dns-listen", f"{LOOPBACK}:{dns}", "--authority-state", state]

    activate(current, previous)
    with run([*command(), "--authority-config", config], root) as listeners:
        check_service(*listeners)
    persisted = snapshot([config, *state.rglob("*")])
    if not any(digest for path, (_, digest) in persisted.items() if path != config):
        raise RuntimeError("initial install left no persisted authority state")

    activate(current, replacement)
    with run(command(), root) as listeners:
        check_service(*listeners)
    expect(snapshot([config, *state.rglob("*")]), persisted, "state after upgrade")

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as blocked:
        blocked.bind((LOOPBACK, 0))
        dns_port = blocked.getsockname()[1]
        expect_bind_failure(command(dns=dns_port), root, "DNS UDP")
        expect(snapshot([config, *state.rglob("*")]), persisted, "state after DNS bind failure")
    with run(command(dns=dns_port), root) as listeners:
        expect(listeners[1], dns_port, "recovered DNS port")
        check_service(*listeners)

    with socket.socket() as blocked:
        blocked.bind((LOOPBACK, 0))
        blocked.listen()
        expect_bind_failure(command(admin=blocked.getsockname()[1]), root, "admin TCP")
        expect(snapshot([config, *state.rglob("*")]), persisted, "state after admin bind failure")
        # Restore the previous release and its working listener configuration.
        activate(current, previous)
        with run(command(), root) as listeners:
            check_service(*listeners)
    expect(snapshot([config, *state.rglob("*")]), persisted, "state after rollback")
    current.unlink()
    expect(current.exists(), False, "removed activation link")
    expect(host_state(), before_host, "host DNS and trust configuration")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="candidate Linux test archive")
    parser.add_argument("--baseline", type=Path, help="previous archive, defaults to the candidate")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="tdns-package-") as temporary:
        smoke(args.baseline or args.archive, args.archive, Path(temporary))
    mode = "two archives" if args.baseline else "same-archive rehearsal"
    print(f"{CASE} passed ({mode}): install, upgrade, failed activation, rollback and removal")
