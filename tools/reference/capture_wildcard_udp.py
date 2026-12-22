"""S03-UDP-DEST-001. Run inside a fresh loopback-only Linux network namespace."""
import argparse
from collections import Counter
from contextlib import ExitStack
import hashlib
import re
import json
import os
from pathlib import Path
import select
import signal
import socket
import struct
import subprocess
import time

from runtime_source import capture_runtime_source

from compare_policy_lists import require
from policy_report_wire import read_name, record_sections

PORT = 54053
NAMES = ["first.q045.example", "second.q045.example"]
ROOT = Path(__file__).resolve().parents[2]


def endpoint(ip):
    return f"[{ip}]:{PORT}" if ":" in ip else f"{ip}:{PORT}"


def query(index, identifier):
    name = b"".join(bytes([len(label)]) + label.encode() for label in NAMES[index].split("."))
    return struct.pack("!6H", identifier, 0x100, 1, 0, 0, 0) + name + b"\x00\x00\x01\x00\x01"


def peer_reply(request, index):
    name, end = read_name(request, 12)
    require(name == NAMES[index] and request[end:end + 4] == b"\x00\x01\x00\x01", "wrong forwarded question")
    return (request[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + request[12:end + 4]
            + b"\xc0\x0c" + struct.pack("!HHIH4B", 1, 1, 60, 4, 192, 0, 2, 40 + index))


def policy(path, destinations, client):
    listeners, groups = [], []
    for ip in dict.fromkeys(destinations):
        group = str(len(groups))
        listeners.append(dict(endpoint=endpoint(ip), group=group))
        groups.append(dict(name=group, block=[name for name, dst in zip(NAMES, destinations) if dst != ip],
                           response=dict(kind="nx_domain")))
    groups.append(dict(name="fallback", block=NAMES, response=dict(kind="nx_domain")))
    network = client + ("/128" if ":" in client else "/32")
    path.write_text(json.dumps(dict(cache_directory="feeds", clients=[network],
                                   advanced=dict(listeners=listeners, groups=groups,
                                                 networks=[dict(network=network, group="fallback")]))))


def receive(client, index, identifier):
    wire, source = client.recvfrom(4096)
    name, end = read_name(wire, 12)
    require(wire[:2] == struct.pack("!H", identifier) and name == NAMES[index]
            and wire[12:end + 4] == query(index, identifier)[12:], "misidentified client reply")
    answers, authority, additional = record_sections(wire)
    require(len(answers) == 1 and not authority and not additional, "unexpected answer sections")
    rr = answers[0]
    address = socket.inet_ntoa(rr.data)
    require((rr.owner, rr.kind, rr.dns_class, address) == (name, 1, 1, f"192.0.2.{40 + index}"),
            "unexpected answer data")
    return dict(id=identifier, name=name, source=source[0], port=source[1],
                scope=source[3] if len(source) == 4 else 0, flags=wire[2:4].hex(),
                address=address, ttl=rr.ttl, wire=wire.hex())


def command(args, folder, bind, peer):
    if args.actor == "reference":
        return [args.dotnet, args.probe, args.outer, ROOT / "evidence/s00/review-2026-12-15/reproduction.json",
                folder, endpoint(bind), peer]
    return [args.daemon, "--admin-listen", "127.0.0.1:0", "--dns-listen", endpoint(bind),
            "--upstream-udp", peer, "--blocking-config", folder / "blocking.json"]


def run(args, case, bind, destinations):
    folder = args.record / case
    folder.mkdir()
    family = socket.AF_INET6 if ":" in bind else socket.AF_INET
    local = "::1" if family == socket.AF_INET6 else "127.0.0.1"
    if args.actor == "rust":
        policy(folder / "blocking.json", destinations, local)
    with ExitStack() as stack:
        def udp(fam, addr):
            sock = stack.enter_context(socket.socket(fam, socket.SOCK_DGRAM))
            sock.bind(addr)
            sock.settimeout(4)
            return sock
        peer = udp(socket.AF_INET, ("127.0.0.1", 0))
        client = udp(family, (local, 0))
        cmd = command(args, folder, bind, f"127.0.0.1:{peer.getsockname()[1]}")
        log = folder / "stdout"
        err = folder / "stderr"
        with log.open("wb") as out, err.open("wb") as errors, subprocess.Popen(
                cmd, stdin=subprocess.PIPE, stdout=out, stderr=errors) as proc:
            try:
                ready = "ready" if args.actor == "reference" else "DNS listening on " + endpoint(bind)
                deadline = time.monotonic() + 8
                while ready not in log.read_text().splitlines():
                    if proc.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError(f"startup failed: {err.read_text()} {log.read_text()}")
                    time.sleep(.02)
                pending = []
                for i, dst in enumerate(destinations):
                    client.sendto(query(i, 100 + i), (dst, PORT))
                    request, address = peer.recvfrom(4096)
                    pending.append((peer_reply(request, i), address))
                rows = []
                for i in (1, 0):
                    peer.sendto(*pending[i])
                    rows.append(receive(client, i, 100 + i))
                if args.actor == "rust" and destinations[0] != destinations[1]:
                    # The other listener group must reject even a now-warm name.
                    client.sendto(query(0, 200), (destinations[1], PORT))
                    denied, _ = client.recvfrom(4096)
                    require(denied[:2] == b"\x00\xc8" and denied[3] & 15 == 3, "listener policy control")
                require(not select.select([peer, client], [], [], .15)[0], "extra peer query or reply")
                if args.actor == "reference":
                    proc.stdin.write(b"stop\n")
                    proc.stdin.flush()
                else:
                    proc.send_signal(signal.SIGTERM)
                require(proc.wait(timeout=5) == 0, "shutdown failed")
            finally:
                if proc.poll() is None:
                    proc.kill()
        with socket.socket(family, socket.SOCK_DGRAM) as new_udp, socket.socket(family) as new_tcp:
            new_udp.bind((bind, PORT))
            new_tcp.bind((bind, PORT))
        data = dict(case=case, destinations=destinations, replies=rows, peer_queries=len(pending),
                    shutdown_rebind=True, pid=proc.pid)
        if args.actor == "reference":
            events = [json.loads(line) for line in log.read_text().splitlines() if line.startswith("{")]
            context = events[1:-1]
            counts = events[-1]["destination_counts"]
            expected = Counter((row["ip"], row["port"]) for row in context)
            require({(row["ip"], row["port"]): row["count"] for row in counts} == expected,
                    "reference internal destination counts disagree with controller events")
            data.update(events[0], context=context, destination_counts=counts)
            log_text = "\n".join(p.read_text() for p in (folder / "logs").glob("*.log"))
            data["failed_source_binds"] = re.findall(r"\[(\[.*?\]:\d+)\] \[UDP\] DNS Server failed to bind\.", log_text)
        else:
            data["context_control"] = destinations[0] != destinations[1]
        return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("actor", choices=["reference", "rust"])
    parser.add_argument("record", type=Path)
    parser.add_argument("outer")
    parser.add_argument("dotnet", type=Path)
    parser.add_argument("probe", type=Path)
    parser.add_argument("daemon", type=Path)
    args = parser.parse_args()
    require(os.readlink("/proc/self/ns/net") != args.outer and socket.if_nameindex() == [(1, "lo")],
            "private loopback namespace required")
    args.record.mkdir()
    cases = [("wildcard4", "0.0.0.0", ["127.0.0.2", "127.0.0.3"]),
             ("concrete4", "127.0.0.2", ["127.0.0.2"] * 2),
             ("wildcard6", "::", ["::1", "fe80::53%1"])]
    result = [run(args, *case) for case in cases]
    folder = args.record / "collision"
    folder.mkdir()
    policy(folder / "blocking.json", cases[0][2], "127.0.0.1")
    with socket.socket(type=socket.SOCK_DGRAM) as occupied:
        occupied.bind(("0.0.0.0", PORT))
        collision = subprocess.run(command(args, folder, "0.0.0.0", "127.0.0.1:54054"), input=b"",
                                   capture_output=True, timeout=8)
        (folder / "stderr").write_bytes(collision.stderr)
        require(collision.returncode != 0 and b"address already in use" in collision.stderr.lower(),
                f"unexpected collision result {collision.stderr!r}")
    record = dict(case="S03-UDP-DEST-001", actor=args.actor, cases=result,
                  collision_exit=collision.returncode)
    if args.actor == "reference":
        record.update(ephemeral_port_range=[int(p) for p in Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split()],
                      server_commit="9c16176002f17d88a255180d2668169411dc39e7",
                      library_commit="e977ca5c56e0eda080b17fcd6eb4291c108be7db",
                      probe_sha256=hashlib.sha256(args.probe.read_bytes()).hexdigest())
    else:
        commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
        record.update(commit=commit, runtime_source=capture_runtime_source(ROOT, commit),
                      binary_sha256=hashlib.sha256(args.daemon.read_bytes()).hexdigest())
    (args.record / "report.json").write_text(json.dumps(record, indent=2) + "\n")


if __name__ == "__main__":
    main()
