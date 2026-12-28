#!/usr/bin/env python3
"""Measure loopback query latency and RSS during a large forwarding reload."""

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import queue
import select
import signal
import socket
import struct
import subprocess
import tempfile
import threading
import time


QUERY_NAME = "x.reload.test"
ANSWER_A = bytes((192, 0, 2, 10))
ANSWER_B = bytes((192, 0, 2, 20))
RULE_COUNT = 1_000
WORKERS = 4
SECONDS = 8
RATE_PER_WORKER = 100


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def query_wire(identifier):
    labels = b"".join(bytes((len(label),)) + label.encode() for label in QUERY_NAME.split("."))
    return struct.pack("!HHHHHH", identifier, 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack("!HH", 1, 1)


def response_wire(query, answer):
    offset = 12
    while query[offset]:
        offset += query[offset] + 1
    question_end = offset + 5
    header = struct.pack("!HHHHHH", struct.unpack_from("!H", query)[0], 0x8180, 1, 1, 0, 0)
    record = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + answer
    return header + query[12:question_end] + record


class Peer:
    def __init__(self, answer):
        self.answer = answer
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(("127.0.0.1", 0))
        self.socket.settimeout(0.02)
        self.count = 0
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    @property
    def endpoint(self):
        host, port = self.socket.getsockname()
        return f"{host}:{port}"

    def _serve(self):
        while not self.stop.is_set():
            try:
                query, client = self.socket.recvfrom(4096)
            except TimeoutError:
                continue
            self.socket.sendto(response_wire(query, self.answer), client)
            self.count += 1

    def close(self):
        self.stop.set()
        self.thread.join()
        self.socket.close()


def config_bytes(peer_a, peer_b, exact):
    rules = [
        {"domains": [f"filler-{index}.scale.test"], "forwarders": ["peer-a"]}
        for index in range(RULE_COUNT)
    ]
    rules.extend([
        {"domains": ["*"], "forwarders": ["peer-a"]},
        {"domains": ["*.reload.test"], "forwarders": ["peer-b"]},
    ])
    if exact:
        rules.append({"domains": [QUERY_NAME], "forwarders": ["peer-a"]})
    config = {
        "networkGroupMap": {"127.0.0.0/8": "main"},
        "forwarders": [
            {"name": "peer-a", "forwarderProtocol": "Udp", "forwarderAddresses": [peer_a], "dnssecValidation": False},
            {"name": "peer-b", "forwarderProtocol": "Udp", "forwarderAddresses": [peer_b], "dnssecValidation": False},
        ],
        "groups": [{"name": "main", "forwardings": rules}],
    }
    return (json.dumps(config, separators=(",", ":")) + "\n").encode()


def daemon(binary, config):
    process = subprocess.Popen(
        [str(binary), "--admin-listen", "127.0.0.1:0", "--dns-listen", "127.0.0.1:0",
         "--forwarding-config", str(config)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1,
    )
    prefix = "DNS listening on "
    lines = queue.Queue()

    def read_ready_lines():
        for line in process.stdout:
            lines.put(line)

    threading.Thread(target=read_ready_lines, daemon=True).start()
    deadline = time.monotonic() + 5
    observed = []
    while time.monotonic() < deadline:
        try:
            line = lines.get(timeout=max(0.001, deadline - time.monotonic()))
        except queue.Empty:
            break
        observed.append(line.rstrip())
        if line.startswith(prefix):
            return process, line[len(prefix):].strip()
        if process.poll() is not None:
            break
    process.kill()
    process.wait()
    stderr = process.stderr.read()
    raise RuntimeError(f"daemon did not announce DNS readiness: {observed!r} {stderr}")


def status_values(pid):
    values = {}
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        if line.startswith(("VmRSS:", "VmHWM:")):
            key, value, _unit = line.split()
            values[key[:-1].lower()] = int(value)
    stat = Path(f"/proc/{pid}/stat").read_text().split()
    values["cpu_ticks"] = int(stat[13]) + int(stat[14])
    return values


def run_trial(binary, label, reload_enabled, workdir, trial_index):
    peer_a, peer_b = Peer(ANSWER_A), Peer(ANSWER_B)
    config = workdir / f"forward-{trial_index}.json"
    initial = config_bytes(peer_a.endpoint, peer_b.endpoint, False)
    config.write_bytes(initial)
    process, listener_text = daemon(binary, config)
    listener = tuple(listener_text.rsplit(":", 1))
    listener = (listener[0], int(listener[1]))
    reload_events = []
    stderr_lines = []
    stderr_stop = threading.Event()

    def drain_stderr():
        while not stderr_stop.is_set():
            line = process.stderr.readline()
            if not line:
                return
            now = time.monotonic_ns()
            stderr_lines.append((now, line.rstrip()))
            if line.startswith("tdnsd: forwarding published generation="):
                reload_events.append((now, line.rstrip()))

    stderr_thread = threading.Thread(target=drain_stderr, daemon=True)
    stderr_thread.start()

    client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    client.settimeout(2)
    client.sendto(query_wire(1), listener)
    first, _origin = client.recvfrom(4096)
    if first[-4:] != ANSWER_B:
        raise RuntimeError("initial route did not select peer B")
    initial_status = status_values(process.pid)

    samples = []
    answers = Counter()
    failures = []
    barrier = threading.Barrier(WORKERS + 1)
    start_ns = time.monotonic_ns()
    duration_ns = SECONDS * 1_000_000_000

    def worker(worker_index):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(2)
        barrier.wait()
        schedule_ns = start_ns
        iteration = 0
        local_samples = []
        local_answers = Counter()
        local_failures = []
        while time.monotonic_ns() < start_ns + duration_ns:
            now = time.monotonic_ns()
            if now < schedule_ns:
                time.sleep((schedule_ns - now) / 1_000_000_000)
            packet = query_wire((worker_index * 10_000 + iteration + 2) & 0xFFFF)
            before = time.monotonic_ns()
            try:
                sock.sendto(packet, listener)
                reply, origin = sock.recvfrom(4096)
                elapsed = time.monotonic_ns() - before
                if origin != listener or reply[:2] != packet[:2] or reply[-4:] not in (ANSWER_A, ANSWER_B):
                    raise ValueError("unexpected reply identity or answer")
                local_answers[reply[-4:].hex()] += 1
                local_samples.append((before - start_ns, elapsed))
            except (OSError, ValueError) as error:
                local_failures.append(str(error))
            iteration += 1
            schedule_ns += 1_000_000_000 // RATE_PER_WORKER
        sock.close()
        samples.extend(local_samples)
        answers.update(local_answers)
        failures.extend(local_failures)

    workers = [threading.Thread(target=worker, args=(index,)) for index in range(WORKERS)]
    for thread in workers:
        thread.start()
    barrier.wait()

    rss_samples = []
    rss_stop = threading.Event()

    def sample_rss():
        while not rss_stop.is_set():
            try:
                values = status_values(process.pid)
            except (FileNotFoundError, ProcessLookupError):
                return
            rss_samples.append((time.monotonic_ns() - start_ns, values["vmrss"], values["vmhwm"]))
            rss_stop.wait(0.01)

    rss_thread = threading.Thread(target=sample_rss, daemon=True)
    rss_thread.start()

    reloads = []
    if reload_enabled:
        for update_index, exact in enumerate((True, False, True)):
            target_ns = start_ns + (2 + 2 * update_index) * 1_000_000_000
            time.sleep(max(0, (target_ns - time.monotonic_ns()) / 1_000_000_000))
            data = config_bytes(peer_a.endpoint, peer_b.endpoint, exact)
            next_path = config.with_suffix(".next")
            next_path.write_bytes(data)
            os.replace(next_path, config)
            sent_ns = time.monotonic_ns()
            os.kill(process.pid, signal.SIGHUP)
            deadline = time.monotonic() + 5
            expected = f"tdnsd: forwarding published generation={update_index + 2}"
            while time.monotonic() < deadline:
                if any(line == expected for _, line in reload_events):
                    break
                time.sleep(0.001)
            else:
                raise RuntimeError(f"missing reload event: {expected}")
            event_ns, event = next(item for item in reversed(reload_events) if item[1] == expected)
            reloads.append({"signal_offset_ns": sent_ns - start_ns,
                            "published_offset_ns": event_ns - start_ns,
                            "publication_latency_ns": event_ns - sent_ns,
                            "config_sha256": sha256(data), "event": event})

    for thread in workers:
        thread.join()
    rss_stop.set()
    rss_thread.join()
    ended_ns = time.monotonic_ns()
    final_status = status_values(process.pid)
    process.terminate()
    process.wait(timeout=3)
    stderr_stop.set()
    stderr_thread.join(timeout=1)
    client.close()
    peer_a.close()
    peer_b.close()
    if process.returncode not in (0, -signal.SIGTERM):
        raise RuntimeError(f"daemon exited unexpectedly: {process.returncode}")
    if failures:
        raise RuntimeError(f"{len(failures)} query failures; first: {failures[0]}")

    return {
        "trial": trial_index,
        "label": label,
        "reload_enabled": reload_enabled,
        "config_bytes": len(initial),
        "initial_config_sha256": sha256(initial),
        "elapsed_ns": ended_ns - start_ns,
        "query_count": len(samples),
        "worker_count": WORKERS,
        "scheduled_rate_per_worker": RATE_PER_WORKER,
        "answer_counts": dict(answers),
        "peer_a_queries": peer_a.count,
        "peer_b_queries": peer_b.count,
        "rss_samples": rss_samples,
        "initial_status": initial_status,
        "final_status": final_status,
        "reloads": reloads,
        "latency_samples_ns": samples,
        "stderr_events": [line for _, line in stderr_lines if line.startswith("tdnsd: forwarding")],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    for binary in (args.baseline, args.candidate):
        if not binary.is_file():
            parser.error(f"binary does not exist: {binary}")

    order = [
        ("baseline", args.baseline, False),
        ("candidate-steady", args.candidate, False),
        ("candidate-reload", args.candidate, True),
        ("candidate-reload", args.candidate, True),
        ("candidate-steady", args.candidate, False),
        ("baseline", args.baseline, False),
        ("candidate-steady", args.candidate, False),
        ("baseline", args.baseline, False),
        ("candidate-reload", args.candidate, True),
        ("baseline", args.baseline, False),
        ("candidate-reload", args.candidate, True),
        ("candidate-steady", args.candidate, False),
    ]
    with tempfile.TemporaryDirectory(prefix="tdns-forwarding-reload-") as temp:
        workdir = Path(temp)
        trials = [run_trial(binary, label, reload_enabled, workdir, index)
                  for index, (label, binary, reload_enabled) in enumerate(order, 1)]
    record = {
        "schema": "technitiumdns-rs.forwarding-reload-performance.v1",
        "scope": "shared-host-loopback-diagnostic",
        "contract": "queries return one of two configured synthetic A records; reload publication does not interrupt the query stream",
        "workload": {"query_name": QUERY_NAME, "rules_per_config": RULE_COUNT + 2,
                     "workers": WORKERS, "seconds_per_trial": SECONDS,
                     "scheduled_rate_per_worker": RATE_PER_WORKER,
                     "workload_sha256": sha256(json.dumps({"name": QUERY_NAME, "rules": RULE_COUNT + 2,
                                                           "workers": WORKERS, "seconds": SECONDS,
                                                           "rate": RATE_PER_WORKER}, sort_keys=True).encode())},
        "binary_sha256": {"baseline": sha256(args.baseline.read_bytes()),
                          "candidate": sha256(args.candidate.read_bytes())},
        "harness_sha256": sha256(Path(__file__).read_bytes()),
        "trials": trials,
        "limitations": ["Shared-host loopback data is diagnostic only.",
                        "The scheduled rate and Python client bound the generated load.",
                        "No acceptance threshold or speedup claim is attached."],
    }
    with args.output.open("x", encoding="utf-8") as destination:
        destination.write(json.dumps(record, indent=2) + "\n")
    print(json.dumps({"output": str(args.output), "trials": len(trials),
                      "binary_sha256": record["binary_sha256"],
                      "harness_sha256": record["harness_sha256"]}, sort_keys=True))


if __name__ == "__main__":
    main()
