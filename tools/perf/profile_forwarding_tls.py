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
ADDRESS = b"\xc0\x00\x02\x09"


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()


def name_end(packet, offset):
    while True:
        length = packet[offset]
        if length & 0xC0 == 0xC0:
            return offset + 2
        if length == 0:
            return offset + 1
        if length & 0xC0 or length > 63:
            raise ValueError("invalid DNS name")
        offset += length + 1


def reply_for(query):
    if len(query) < 17 or struct.unpack_from("!H", query, 4)[0] != 1:
        raise ValueError("expected one DNS question")
    end = name_end(query, 12) + 4
    if query[end - 4 : end] != b"\x00\x01\x00\x01":
        raise ValueError("expected A IN")
    header = query[:2] + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + ADDRESS
    return header + query[12:end] + answer


def receive_exact(stream, count):
    data = bytearray()
    while len(data) < count:
        try:
            piece = stream.recv(count - len(data))
        except socket.timeout:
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
        self.queries = 0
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
                    length = receive_exact(stream, 2)
                    if length is None:
                        return
                    query = receive_exact(stream, int.from_bytes(length, "big"))
                    if query is None:
                        raise EOFError("missing DNS payload")
                    response = reply_for(query)
                    stream.sendall(len(response).to_bytes(2, "big") + response)
                    with self.lock:
                        self.queries += 1
        except (OSError, EOFError, ValueError) as error:
            if not self.stop.is_set():
                with self.lock:
                    self.errors.append(str(error))
        finally:
            connection.close()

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


def verify_reply(query, response):
    if len(response) < 33 or response[:2] != query[:2]:
        raise ValueError("wrong response ID or length")
    flags, questions, answers = struct.unpack_from("!HHH", response, 2)
    if flags & 0x800F != 0x8000 or (questions, answers) != (1, 1):
        raise ValueError(f"wrong response code or counts: flags={flags:#06x} questions={questions} answers={answers}")
    question_end = name_end(response, 12) + 4
    if response[12:question_end] != query[12:]:
        raise ValueError("wrong response question")
    answer_start = name_end(response, question_end)
    kind, dns_class, ttl, length = struct.unpack_from("!HHIH", response, answer_start)
    if (kind, dns_class, length) != (1, 1, 4) or not 1 <= ttl <= 60:
        raise ValueError("wrong answer type or TTL")
    if response[answer_start + 10 : answer_start + 14] != ADDRESS:
        raise ValueError("wrong answer address")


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


def read_ready(process):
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
            if line.startswith(b"DNS listening on "):
                return ("127.0.0.1", int(line.rsplit(b":", 1)[1]))


def trial(binary, cert, key, questions, directory):
    peer = Peer(cert, key)
    process = None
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
            cold = [exchange(client, listener, query_wire(i)) for i in range(questions)]
            cold_connections = peer.handshakes
            warm = [exchange(client, listener, query_wire(i)) for i in range(questions)]
        if peer.errors or peer.queries != questions + 1 or peer.handshakes < 1:
            raise ValueError(f"peer counts or errors: {peer.handshakes}, {peer.queries}, {peer.errors}")
        return {"cold_us": cold, "warm_us": warm,
                "cold_p50_us": statistics.median(cold), "cold_p95_us": percentile(cold, 0.95),
                "warm_p50_us": statistics.median(warm), "warm_p95_us": percentile(warm, 0.95),
                "tls_handshakes_after_cold": cold_connections,
                "tls_handshakes_after_warm": peer.handshakes,
                "upstream_queries": peer.queries}
    finally:
        if process is not None:
            process.send_signal(signal.SIGTERM)
            try:
                process.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()
        peer.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=ROOT / "target/release/tdnsd")
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--questions", type=int, default=64)
    args = parser.parse_args()
    if args.runs < 1 or not 1 <= args.questions <= 1000:
        parser.error("runs must be positive and questions must be 1..1000")
    binary = args.binary.resolve(strict=True)
    print(json.dumps({"kind": "provenance", "commit": git("rev-parse", "HEAD"),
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
