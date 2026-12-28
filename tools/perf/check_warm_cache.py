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
    def __init__(self, binary_sha256, address):
        self.binary_sha256 = binary_sha256
        self.socket = socket.socket(type=socket.SOCK_DGRAM)
        self.socket.bind((address, 0))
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
    return ttl


def direct_peer_query(client, peer, name, identifier):
    """Inject one controlled miss and validate the observer's own response."""
    wire = question(name, identifier)
    endpoint = peer.socket.getsockname()
    client.sendto(wire, endpoint)
    reply, source = client.recvfrom(4096)
    if source != endpoint or reply[:2] != wire[:2]:
        raise ValueError("injected peer query did not return from the peer")


def run_row(peer, client, listener, name, view, count, first_id, inject_peer_query):
    before, errors = peer.snapshot()
    if errors:
        raise ValueError(f"peer observer failed: {errors}")
    samples = []
    for offset in range(count):
        sample_before, errors = peer.snapshot()
        if errors:
            raise ValueError(f"peer observer failed before {name} sample {offset}: {errors}")
        started = time.perf_counter_ns()
        ttl = exchange(client, listener, name, first_id + offset)
        elapsed_ns = time.perf_counter_ns() - started
        if inject_peer_query and offset == count // 2:
            direct_peer_query(client, peer, name, first_id + count)
        sample_after, errors = peer.snapshot()
        if errors or sample_after != sample_before:
            raise ValueError(
                f"timed {name} sample {offset} reached peer: "
                f"before={sample_before} after={sample_after} errors={errors}"
            )
        samples.append({"query_id": first_id + offset, "elapsed_ns": elapsed_ns,
                        "remaining_ttl": ttl, "view": view, "transport": "udp",
                        "binary_sha256": peer.binary_sha256,
                        "peer_before": sample_before, "peer_after": sample_after})
    time.sleep(0.1)
    after, errors = peer.snapshot()
    if errors or after != before:
        raise ValueError(f"timed {name} row reached peer: before={before} after={after} errors={errors}")
    return {"name": name, "warm_queries": count,
            "elapsed_ns": sum(sample["elapsed_ns"] for sample in samples),
            "view": view, "transport": "udp", "binary_sha256": peer.binary_sha256,
            "peer_before": before, "peer_after": after, "samples": samples}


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
    view_addresses = {"view-a": "127.0.0.11", "view-b": "127.0.0.12"}
    peers = {view: Peer(binary_sha256, address) for view, address in view_addresses.items()}
    try:
        forwarders = []
        groups = []
        for view, peer in peers.items():
            forwarder_name = f"peer-{view}"
            forwarders.append({"name": forwarder_name, "forwarderProtocol": "Udp",
                               "forwarderAddresses": [f"{peer.socket.getsockname()[0]}:{peer.socket.getsockname()[1]}"],
                               "dnssecValidation": False})
            groups.append({"name": view, "forwardings": [
                {"domains": [POSITIVE, NEGATIVE], "forwarders": [forwarder_name]}]})
        configuration = {"networkGroupMap": {
            "127.0.0.2/32": "view-a", "127.0.0.3/32": "view-b"},
            "forwarders": forwarders, "groups": groups}
        with tempfile.TemporaryDirectory(prefix="tdns-warm-cache-") as temporary:
            config = Path(temporary) / "forwarding.json"
            config.write_text(json.dumps(configuration))
            command = [str(binary), "--admin-listen", LOCAL + ":0", "--dns-listen", LOCAL + ":0",
                       "--forwarding-config", str(config)]
            with subprocess.Popen(command, stdout=subprocess.PIPE) as daemon:
                try:
                    listener = read_ready(daemon)
                    rows = []
                    for view_index, (view, source_ip) in enumerate(view_addresses.items()):
                        peer = peers[view]
                        with socket.socket(type=socket.SOCK_DGRAM) as client:
                            client.bind((source_ip, 0))
                            client.settimeout(2)
                            exchange(client, listener, POSITIVE, 1 + view_index * 2)
                            exchange(client, listener, NEGATIVE, 2 + view_index * 2)
                            before, errors = peer.snapshot()
                            if errors or before != {POSITIVE: 1, NEGATIVE: 1}:
                                raise ValueError(f"{view} warm-up peer observations differ: {before}, {errors}")
                            for name_index, name in enumerate((POSITIVE, NEGATIVE)):
                first_id = 5 + name_index * (arguments.queries + 1)
                                rows.append(run_row(
                                    peer, client, listener, name, view, arguments.queries, first_id,
                                    arguments.inject_peer_query and view_index == 0 and name_index == 0))
                    print(json.dumps({"schema": 2, "case": "S15-IO-001",
                                      "binary_sha256": binary_sha256,
                                      "harness_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                                      "views": list(view_addresses), "rows": rows}, sort_keys=True))
                finally:
                    daemon.terminate()
                    try:
                        daemon.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        daemon.kill()
                        daemon.wait(timeout=5)
    finally:
        for peer in peers.values():
            peer.close()


if __name__ == "__main__":
    main()
