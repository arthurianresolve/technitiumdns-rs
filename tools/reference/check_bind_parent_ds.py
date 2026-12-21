#!/usr/bin/env python3
"""Replay S05-PQ-DNSSEC-001 against synthetic BIND zones in private networks.

Build tdnsd with tdns-resolver/fixture-roots and supply a BIND named binary
with MLDSA44 support. Each trial runs in a fresh user and network namespace.
Only public signed zones and typed observations are retained in Git.
"""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "evidence/s05/fixtures/q044-bind-live"
SCENARIOS = (
    "valid", "bad_ds", "bad_leaf", "mixed", "mixed_bad_pq",
    "pqonly_valid", "pqonly_bad_pq",
)
BOGUS = {"bad_ds", "bad_leaf"}
PEERS = (("root", "127.0.0.1", "."), ("test", "127.0.0.13", "test."),
         ("child", "127.0.0.14", "example.test."))
REQUIRED_QUERIES = {
    "root": {("test", "NS"), ("test", "DS"), (".", "DNSKEY")},
    "test": {("example.test", "NS"), ("example.test", "DS"), ("test", "DNSKEY")},
    "child": {("www.example.test", "A"), ("example.test", "DNSKEY")},
}


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def wait_port(address, process):
    for _ in range(100):
        if process.poll() is not None:
            raise RuntimeError(f"process exited before readiness: {process.args}")
        try:
            with socket.create_connection(address, timeout=0.1):
                return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError(f"no listener at {address}")


def query_wire(identifier, cd, *, options=b""):
    name = b"\x03www\x07example\x04test\x00"
    flags = 0x0100 | (0x0010 if cd else 0)
    return (struct.pack("!HHHHHH", identifier, flags, 1, 0, 0, 1) + name
            + struct.pack("!HH", 1, 1) + b"\x00"
            + struct.pack("!HHIH", 41, 1232, 0x8000, len(options)) + options)


def response(wire):
    ident, flags, questions, answers, authority, additional = struct.unpack(
        "!HHHHHH", wire[:12]
    )
    position = 12

    def skip_name(position):
        while True:
            length = wire[position]
            if length & 0xC0 == 0xC0:
                return position + 2
            if length == 0:
                return position + 1
            position += length + 1

    for _ in range(questions):
        position = skip_name(position) + 4
    ede = []
    for count in (answers, authority, additional):
        for _ in range(count):
            position = skip_name(position)
            rrtype, _, _, length = struct.unpack("!HHIH", wire[position:position + 10])
            position += 10
            if rrtype == 41:
                end = position + length
                while position < end:
                    code, size = struct.unpack("!HH", wire[position:position + 4])
                    position += 4
                    if code == 15 and size >= 2:
                        ede.append(struct.unpack("!H", wire[position:position + 2])[0])
                    position += size
            else:
                position += length
    return {"id": ident, "rcode": flags & 15, "ad": bool(flags & 0x20),
            "tc": bool(flags & 0x200), "answers": answers,
            "authority": authority, "additional": additional,
            "ede": ede, "bytes": len(wire)}


def tcp_exchange(address, query, *, source=None):
    with socket.create_connection(address, timeout=4, source_address=source) as tcp, tcp.makefile("rb") as stream:
        tcp.sendall(struct.pack("!H", len(query)) + query)
        prefix = stream.read(2)
        if len(prefix) != 2:
            raise EOFError("short DNS-over-TCP length prefix")
        length, = struct.unpack("!H", prefix)
        reply = stream.read(length)
        if len(reply) != length:
            raise EOFError("short DNS-over-TCP message")
        return reply


def dns_query(cd):
    query = query_wire(0x4410 + cd, cd)
    address = ("127.0.0.1", 15354)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.settimeout(4)
        udp.sendto(query, address)
        udp_reply = udp.recv(65535)
    tcp_reply = tcp_exchange(address, query)
    return {"cd": cd, "udp": response(udp_reply), "tcp": response(tcp_reply)}


def run_child(scenario, named, daemon, manifest):
    if os.environ.get("TDNS_OUTER_NETNS") == os.readlink("/proc/self/ns/net"):
        raise RuntimeError("refusing to run BIND peers outside a private network namespace")
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    for address in ("127.0.0.13", "127.0.0.14"):
        subprocess.run(["ip", "addr", "add", f"{address}/8", "dev", "lo"], check=True)
    processes = []
    handles = []
    with tempfile.TemporaryDirectory(prefix="q044-bind-parent-") as temp:
        directory = Path(temp)
        try:
            for label, address, zone in PEERS:
                peer = directory / label
                peer.mkdir()
                fixture = FIXTURES / manifest["zones"][manifest["scenarios"][scenario][
                    ("root", "test", "child").index(label)
                ]]
                (peer / "zone.db.signed").write_bytes(fixture.read_bytes())
                (peer / "named.conf").write_text(
                    "options {\n"
                    f'  directory "{peer}";\n'
                    f"  listen-on port 53 {{ {address}; }};\n"
                    "  listen-on-v6 { none; };\n"
                    "  recursion no;\n"
                    "  allow-query { 127.0.0.0/8; };\n"
                    "  dnssec-validation no;\n"
                    "  querylog yes;\n"
                    f'  pid-file "{peer / "named.pid"}";\n'
                    "};\n"
                    f'zone "{zone}" {{ type primary; file "zone.db.signed"; }};\n'
                )
                log = (peer / "named.log").open("w")
                handles.append(log)
                process = subprocess.Popen(
                    [str(named), "-c", str(peer / "named.conf"), "-g", "-n", "1"],
                    stdout=log, stderr=subprocess.STDOUT,
                )
                processes.append(process)
                wait_port((address, 53), process)
            root_key = list(base64.b64decode(manifest["root_anchor_base64"], validate=True))
            if len(root_key) != 32:
                raise ValueError("root fixture key must be 32 bytes")
            config = {"views": [{"clients": "127.0.0.0/8", "default": {
                "mode": "iterative", "roots": ["127.0.0.1"], "validate": True,
                "fixture_key": root_key,
            }}]}
            (directory / "resolver.json").write_text(json.dumps(config))
            daemon_log = directory / "daemon.log"
            log = daemon_log.open("w")
            handles.append(log)
            process = subprocess.Popen(
                [str(daemon), "--admin-listen", "127.0.0.1:0", "--dns-listen",
                 "127.0.0.1:15354", "--resolver-config", str(directory / "resolver.json")],
                stdout=log, stderr=subprocess.STDOUT,
            )
            processes.append(process)
            for _ in range(100):
                if process.poll() is not None:
                    raise RuntimeError("daemon exited before readiness")
                if "DNS listening" in daemon_log.read_text():
                    break
                time.sleep(0.05)
            else:
                raise TimeoutError("daemon readiness")
            answers = [dns_query(False), dns_query(True)]
        finally:
            for process in reversed(processes):
                if process.poll() is None:
                    process.terminate()
            for process in reversed(processes):
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            for handle in handles:
                handle.close()
        peers = {}
        for label, _, _ in PEERS:
            log = (directory / label / "named.log").read_text()
            queries = re.findall(r"query: ([^ ]+) IN ([A-Z0-9]+)", log)
            peers[label] = sorted({f"{name} {rrtype}" for name, rrtype in queries})
        return {"scenario": scenario, "responses": answers, "peer_queries": peers}


def check_trial(trial):
    scenario = trial["scenario"]
    for peer, required in REQUIRED_QUERIES.items():
        observed = set(trial["peer_queries"][peer])
        missing = {f"{name} {rrtype}" for name, rrtype in required} - observed
        if missing:
            raise AssertionError(f"{scenario} {peer} missing queries: {missing}")
    checked, unchecked = trial["responses"]
    if checked["cd"] or not unchecked["cd"]:
        raise AssertionError("CD trial order changed")
    if scenario in BOGUS:
        for transport in ("udp", "tcp"):
            reply = checked[transport]
            if reply["rcode"] != 2 or reply["ad"] or 6 not in reply["ede"]:
                raise AssertionError(f"{scenario} checked {transport}: {reply}")
        if (unchecked["udp"]["rcode"], unchecked["tcp"]["rcode"]) != (0, 0):
            raise AssertionError(f"{scenario} CD result did not bypass validation")
        if unchecked["tcp"]["ad"]:
            raise AssertionError(f"{scenario} bogus CD answer has AD")
    else:
        for response_set in (checked, unchecked):
            udp, tcp = response_set["udp"], response_set["tcp"]
            if (udp["rcode"], udp["ad"], udp["tc"]) != (0, True, True):
                raise AssertionError(f"{scenario} UDP: {udp}")
            if tcp["rcode"] != 0 or not tcp["ad"] or tcp["tc"] or tcp["answers"] < 2:
                raise AssertionError(f"{scenario} TCP: {tcp}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--named", type=Path, required=True)
    parser.add_argument("--daemon", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--child", choices=SCENARIOS)
    args = parser.parse_args()
    named, daemon = args.named.resolve(), args.daemon.resolve()
    manifest = json.loads((FIXTURES / "manifest.json").read_text())
    if args.child:
        if not os.environ.get("TDNS_OUTER_NETNS"):
            raise RuntimeError("child requires outer namespace identity")
        print(json.dumps(run_child(args.child, named, daemon, manifest)))
        return
    outer = os.readlink("/proc/self/ns/net")
    runs = []
    for scenario in SCENARIOS:
        pair = []
        for _ in range(2):
            command = ["unshare", "--user", "--map-root-user", "--net", "--",
                       sys.executable, str(Path(__file__).resolve()),
                       "--named", str(named), "--daemon", str(daemon),
                       "--child", scenario]
            completed = subprocess.run(
                command, capture_output=True, text=True, timeout=45,
                env={**os.environ, "TDNS_OUTER_NETNS": outer},
            )
            if completed.returncode:
                raise RuntimeError(f"{scenario}: {completed.stderr.strip()}")
            trial = json.loads(completed.stdout)
            check_trial(trial)
            pair.append(trial)
        if pair[0]["responses"] != pair[1]["responses"]:
            raise AssertionError(f"{scenario}: independent reply trials differ")
        runs.append({"scenario": scenario, "first": pair[0], "repeat": pair[1]})
    report = {
        "case": "S05-PQ-DNSSEC-001",
        "source_commit": subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
        ).strip(),
        "cargo_lock_sha256": sha256(ROOT / "Cargo.lock"),
        "daemon_sha256": sha256(daemon),
        "named_sha256": sha256(named),
        "fixture_sha256": {name: sha256(FIXTURES / path)
                           for name, path in manifest["zones"].items()},
        "trials": runs,
    }
    if args.output:
        args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(f"{len(SCENARIOS)} scenarios x 2 private namespaces: passing; "
          f"daemon {report['daemon_sha256'][:12]}, named {report['named_sha256'][:12]}")


if __name__ == "__main__":
    main()
