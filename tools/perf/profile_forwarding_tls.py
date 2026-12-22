#!/usr/bin/env python3
"""Loopback diagnostic for project-owned DoT forwarding connections.

Run against a locked release build. JSON lines include every measured latency;
this shared-host profile is not S15 production performance acceptance.
"""

import argparse
import hashlib
import json
import math
import os
import platform
import select
import signal
import socket
import ssl
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/reference"))
from policy_report_wire import read_name, record_sections

ADDRESS = b"\xc0\x00\x02\x09"


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()


def reply_for(query):
    if len(query) < 17 or struct.unpack_from("!H", query, 4)[0] != 1:
        raise ValueError("expected one DNS question")
    end = read_name(query, 12)[1] + 4
    if query[end - 4 : end] != b"\x00\x01\x00\x01":
        raise ValueError("expected A IN")
    header = query[:2] + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + ADDRESS
    return header + query[12:end] + answer


def receive_exact(stream, count, stop=None):
    data = bytearray()
    while len(data) < count:
        try:
            piece = stream.recv(count - len(data))
        except socket.timeout:
            if stop is None:
                raise
            if stop.is_set():
                return None
            continue
        if not piece:
            if not data:
                return None
            raise EOFError("partial DNS frame")
        data.extend(piece)
    return bytes(data)


class Peer:
    def __init__(self, cert, key):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        context.set_alpn_protocols(["dot"])
        self.context = context
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen()
        self.listener.settimeout(0.1)
        self.address = self.listener.getsockname()
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.handshakes = 0
        self.questions = []
        self.errors = []
        self.workers = []
        self.acceptor = threading.Thread(target=self.accept, daemon=True)
        self.acceptor.start()

    def accept(self):
        while not self.stop.is_set():
            try:
                connection, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            worker = threading.Thread(target=self.handle, args=(connection,), daemon=True)
            self.workers.append(worker)
            worker.start()

    def handle(self, connection):
        try:
            connection.settimeout(0.5)
            with self.context.wrap_socket(connection, server_side=True) as stream:
                with self.lock:
                    self.handshakes += 1
                while not self.stop.is_set():
                    length = receive_exact(stream, 2, self.stop)
                    if length is None:
                        return
                    query = receive_exact(stream, int.from_bytes(length, "big"), self.stop)
                    if query is None:
                        raise EOFError("missing DNS payload")
                    response = reply_for(query)
                    with self.lock:
                        self.questions.append(read_name(query, 12)[0])
                    stream.sendall(len(response).to_bytes(2, "big") + response)
        except (OSError, EOFError, ValueError) as error:
            if not self.stop.is_set():
                with self.lock:
                    self.errors.append(str(error))
        finally:
            connection.close()

    def snapshot(self):
        with self.lock:
            return self.handshakes, self.questions.copy(), self.errors.copy()

    @property
    def queries(self):
        with self.lock:
            return len(self.questions)

    def close(self):
        self.stop.set()
        self.listener.close()
        self.acceptor.join(timeout=1)
        for worker in self.workers:
            worker.join(timeout=1)


def query_wire(index):
    name = f"q{index:04d}.profile.example."
    labels = b"".join(bytes([len(label)]) + label.encode() for label in name[:-1].split("."))
    return struct.pack("!HHHHHH", index + 1, 0x0100, 1, 0, 0, 0) + labels + b"\0\0\1\0\1"


def verify_reply(query, response, *, min_ttl=1, max_ttl=60):
    if len(response) < 33 or response[:2] != query[:2]:
        raise ValueError("wrong response ID or length")
    flags, questions, answers = struct.unpack_from("!HHH", response, 2)
    if flags & 0xFA0F != 0x8000 or (questions, answers) != (1, 1):
        raise ValueError(f"wrong response flags or counts: {flags:#06x}, {questions}, {answers}")
    name, end = read_name(response, 12)
    if response[12:end + 4] != query[12:]:
        raise ValueError("wrong response question")
    records, _, _ = record_sections(response)
    answer, = records
    if (answer.owner, answer.kind, answer.dns_class, answer.data) != (name, 1, 1, ADDRESS):
        raise ValueError("wrong answer owner, type, class or address")
    if not min_ttl <= answer.ttl <= max_ttl:
        raise ValueError("wrong answer TTL")


def percentile(values, fraction):
    return sorted(values)[math.ceil(len(values) * fraction) - 1]


def exchange(client, listener, query):
    started = time.perf_counter_ns()
    client.sendto(query, listener)
    reply, source = client.recvfrom(4096)
    elapsed = (time.perf_counter_ns() - started) // 1000
    if source != listener:
        raise ValueError("response came from another listener")
    verify_reply(query, reply)
    return elapsed


def read_ready(process, listener=b"DNS"):
    deadline = time.monotonic() + 5
    pending = b""
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("daemon readiness timed out")
        ready, _, _ = select.select([process.stdout.fileno()], [], [], remaining)
        if not ready:
            raise TimeoutError("daemon readiness timed out")
        chunk = os.read(process.stdout.fileno(), 4096)
        if not chunk:
            raise RuntimeError(f"daemon exited before DNS readiness: {process.poll()}")
        pending += chunk
        while b"\n" in pending:
            line, pending = pending.split(b"\n", 1)
            if line.startswith(listener + b" listening on "):
                return ("127.0.0.1", int(line.rsplit(b":", 1)[1]))


def trial(binary, cert, key, questions, directory):
    peer = Peer(cert, key)
    process = None
    completed = False
    try:
        endpoint = f"tls://peer.lab.example.com:{peer.address[1]} (127.0.0.1:{peer.address[1]})"
        config = {
            "networkGroupMap": {"127.0.0.1/32": "one"},
            "forwarders": [{"name": "peer", "forwarderProtocol": "Tls",
                            "forwarderAddresses": [endpoint], "dnssecValidation": False}],
            "groups": [{"name": "one", "forwardings": [
                {"domains": ["profile.example"], "forwarders": ["peer"]}]}],
        }
        config_path = Path(directory) / "forwarding.json"
        config_path.write_text(json.dumps(config))
        process = subprocess.Popen(
            [str(binary), "--admin-listen", "127.0.0.1:0", "--dns-listen", "127.0.0.1:0",
             "--forwarding-config", str(config_path), "--forwarding-ca", str(cert)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        listener = read_ready(process)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.bind(("127.0.0.1", 0))
            client.settimeout(3)
            try:
                exchange(client, listener, query_wire(questions))  # discarded warm-up
            except (OSError, ValueError) as error:
                raise RuntimeError(
                    f"warm-up failed: {error}; peer handshakes={peer.handshakes}, "
                    f"queries={peer.queries}, errors={peer.errors}"
                ) from error
            _, primed, _ = peer.snapshot()
            cold = [exchange(client, listener, query_wire(i)) for i in range(questions)]
            cold_connections, after_cold, _ = peer.snapshot()
            warm = [exchange(client, listener, query_wire(i)) for i in range(questions)]
        warm_connections, after_warm, errors = peer.snapshot()
        expected = [read_name(query_wire(i), 12)[0] for i in [questions, *range(questions)]]
        if (errors or primed != expected[:1] or after_cold != expected or after_warm != expected
                or not 1 <= cold_connections == warm_connections <= len(expected)):
            raise ValueError(f"unexpected peer activity: {cold_connections}, {warm_connections}, {errors}")
        completed = True
        return {"cold_us": cold, "warm_us": warm,
                "upstream_after_warmup": len(primed), "upstream_after_cold": len(after_cold),
                "cold_p50_us": statistics.median(cold), "cold_p95_us": percentile(cold, 0.95),
                "warm_p50_us": statistics.median(warm), "warm_p95_us": percentile(warm, 0.95),
                "tls_handshakes_after_cold": cold_connections,
                "tls_handshakes_after_warm": warm_connections,
                "upstream_queries": len(after_warm)}
    finally:
        if process is not None:
            process.send_signal(signal.SIGTERM)
            try:
                process.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()
        peer.close()
        if completed and (process.returncode != 0 or peer.snapshot() != (warm_connections, after_warm, [])):
            raise ValueError("late peer work, peer error or unsuccessful daemon shutdown")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=ROOT / "target/release/tdnsd")
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--questions", type=int, default=64)
    args = parser.parse_args()
    if args.runs < 1 or not 1 <= args.questions <= 1000:
        parser.error("runs must be positive and questions must be 1..1000")
    binary = args.binary.resolve(strict=True)
    print(json.dumps({"kind": "provenance", "profile_version": 2, "commit": git("rev-parse", "HEAD"),
                      "dirty": bool(git("status", "--porcelain")),
                      "binary_sha256": sha256(binary), "harness_sha256": sha256(__file__),
                      "lock_sha256": sha256(ROOT / "Cargo.lock"),
                      "host": platform.platform(), "python": sys.version.split()[0],
                      "openssl": ssl.OPENSSL_VERSION, "runs": args.runs,
                      "questions": args.questions, "path": "selected DoT forwarding",
                      "status": "diagnostic, not S15 release acceptance"}), flush=True)
    with tempfile.TemporaryDirectory(prefix="tdns-tls-profile-") as temporary:
        cert = Path(temporary) / "peer.pem"
        key = Path(temporary) / "peer.key"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-subj", "/CN=peer.lab.example.com", "-addext",
             "subjectAltName=DNS:peer.lab.example.com", "-addext",
             "basicConstraints=critical,CA:FALSE", "-addext",
             "extendedKeyUsage=serverAuth", "-keyout", str(key),
             "-out", str(cert)], check=True, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        os.chmod(key, 0o600)
        for index in range(args.runs):
            row = trial(binary, cert, key, args.questions, temporary)
            print(json.dumps({"kind": "trial", "run": index + 1, **row}), flush=True)


if __name__ == "__main__":
    main()
