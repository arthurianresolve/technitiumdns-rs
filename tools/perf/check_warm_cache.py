"""S15-IO-001: verify that timed positive and negative warm hits avoid the peer."""

import argparse
import hashlib
import json
from pathlib import Path
import socket
import struct
import subprocess
import threading
import time

from profile_forwarding_tls import read_ready

LOCAL = "127.0.0.1"
POSITIVE = "positive.cache.example"
NEGATIVE = "negative.cache.example"
ADDRESS = socket.inet_aton("192.0.2.9")


def question(name, identifier):
    labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
    return struct.pack("!HHHHHH", identifier, 0x0100, 1, 0, 0, 0) + labels + b"\0\0\1\0\1"


def question_end(wire):
    offset = 12
    while wire[offset]:
        offset += wire[offset] + 1
    return offset + 5


def response(query):
    end = question_end(query)
    name = query[12:end - 5]
    positive = name == POSITIVE_NAME
    if not positive and name != NEGATIVE_NAME:
        raise ValueError("unexpected peer question")
    if query[end - 4:end] != b"\0\1\0\1":
        raise ValueError("unexpected peer type or class")
    if positive:
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + ADDRESS
        header = struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
    else:
        soa = (b"\x02ns\x07example\0\x0ahostmaster\x07example\0"
               + struct.pack("!IIIII", 1, 60, 60, 60, 60))
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 6, 1, 60, len(soa)) + soa
        header = struct.pack("!HHHHH", 0x8183, 1, 0, 1, 0)
    return query[:2] + header + query[12:end] + answer


POSITIVE_NAME = question(POSITIVE, 0)[12:-5]
NEGATIVE_NAME = question(NEGATIVE, 0)[12:-5]


class Peer:
    def __init__(self):
        self.socket = socket.socket(type=socket.SOCK_DGRAM)
        self.socket.bind((LOCAL, 0))
        self.socket.settimeout(0.1)
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.counts = {POSITIVE: 0, NEGATIVE: 0}
        self.errors = []
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        while not self.stop.is_set():
            try:
                wire, address = self.socket.recvfrom(4096)
                name = wire[12:question_end(wire) - 5]
                result = response(wire)
                selected = POSITIVE if name == POSITIVE_NAME else NEGATIVE
                with self.lock:
                    self.counts[selected] += 1
                self.socket.sendto(result, address)
            except socket.timeout:
                continue
            except (OSError, ValueError, IndexError) as error:
                if not self.stop.is_set():
                    with self.lock:
                        self.errors.append(str(error))
                    return

    def snapshot(self):
        with self.lock:
            return self.counts.copy(), self.errors.copy()

    def close(self):
        self.stop.set()
        self.socket.close()
        self.thread.join(timeout=1)


def exchange(client, listener, name, identifier):
    wire = question(name, identifier)
    client.sendto(wire, listener)
    reply, source = client.recvfrom(4096)
    if len(reply) < 12 or source != listener or reply[:2] != wire[:2]:
        raise ValueError(f"incorrect {name} reply identity")
    flags, questions, answers, authority, additional = struct.unpack_from("!HHHHH", reply, 2)
    expected_rcode = 0 if name == POSITIVE else 3
    if (flags & 0x8000 == 0 or flags & 15 != expected_rcode
            or questions != 1 or additional != 0
            or (answers, authority) != ((1, 0) if name == POSITIVE else (0, 1))):
        raise ValueError(f"incorrect {name} reply header")
    end = question_end(reply)
    if reply[12:end] != wire[12:]:
        raise ValueError(f"incorrect {name} reply question")
    if reply[end:end + 2] != b"\xc0\x0c":
        raise ValueError(f"incorrect {name} record owner")
    kind, dns_class, ttl, length = struct.unpack_from("!HHIH", reply, end + 2)
    data = reply[end + 12:end + 12 + length]
    if dns_class != 1 or not 1 <= ttl <= 60 or len(data) != length:
        raise ValueError(f"incorrect {name} record class, TTL or length")
    if name == POSITIVE and (kind != 1 or data != ADDRESS):
        raise ValueError("positive answer changed")
    if name == NEGATIVE and (kind != 6 or length < 20):
        raise ValueError("negative SOA missing")


def run_row(peer, client, listener, name, count, first_id, inject_peer_query):
    before, errors = peer.snapshot()
    if errors:
        raise ValueError(f"peer observer failed: {errors}")
    start = time.perf_counter_ns()
    for offset in range(count):
        exchange(client, listener, name, first_id + offset)
        if inject_peer_query and offset == count // 2:
            exchange(client, peer.socket.getsockname(), name, first_id + count)
    elapsed_ns = time.perf_counter_ns() - start
    time.sleep(0.1)
    after, errors = peer.snapshot()
    if errors or after != before:
        raise ValueError(f"timed {name} row reached peer: before={before} after={after} errors={errors}")
    return {"name": name, "warm_queries": count, "elapsed_ns": elapsed_ns,
            "peer_before": before, "peer_after": after}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("daemon", type=Path, help="path to the tdnsd binary")
    parser.add_argument("--queries", type=int, default=100, help="timed queries per answer type")
    parser.add_argument("--inject-peer-query", action="store_true",
                        help="negative control: add one timed query to the peer")
    arguments = parser.parse_args()
    if not 2 <= arguments.queries <= 32765:
        parser.error("--queries must be between 2 and 32765")
    binary = arguments.daemon.resolve()
    with binary.open("rb") as source:
        binary_sha256 = hashlib.file_digest(source, "sha256").hexdigest()
    peer = Peer()
    try:
        command = [str(binary), "--admin-listen", LOCAL + ":0", "--dns-listen", LOCAL + ":0",
                   "--upstream-udp", f"{LOCAL}:{peer.socket.getsockname()[1]}"]
        with subprocess.Popen(command, stdout=subprocess.PIPE) as daemon:
            try:
                listener = read_ready(daemon)
                with socket.socket(type=socket.SOCK_DGRAM) as client:
                    client.bind((LOCAL, 0))
                    client.settimeout(2)
                    exchange(client, listener, POSITIVE, 1)
                    exchange(client, listener, NEGATIVE, 2)
                    before, errors = peer.snapshot()
                    if errors or before != {POSITIVE: 1, NEGATIVE: 1}:
                        raise ValueError(f"warm-up peer observations differ: {before}, {errors}")
                    rows = []
                    for index, name in enumerate((POSITIVE, NEGATIVE)):
                        rows.append(run_row(peer, client, listener, name, arguments.queries,
                                            3 + index * (arguments.queries + 1),
                                            arguments.inject_peer_query and index == 0))
                    print(json.dumps({"case": "S15-IO-001",
                                      "binary_sha256": binary_sha256,
                                      "rows": rows}, sort_keys=True))
            finally:
                daemon.terminate()
                try:
                    daemon.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    daemon.kill()
                    daemon.wait(timeout=5)
    finally:
        peer.close()


if __name__ == "__main__":
    main()
