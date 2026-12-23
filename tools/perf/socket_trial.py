"""Measure verified Linux loopback UDP batches and the default ingress boundaries."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import select
import socket
import struct
import time

from check_route_limits import daemon
from profile_forwarding_tls import read_ready, read_name, record_sections
from replay_authority import query, zones
from replay_resolver_service import channel, hold as hold_query, release, target
from compare_policy_lists import require


ADDRESSES = {"authority": "192.0.2.2", "policy": "192.0.2.77",
             "warm": "192.0.2.9", "cold": "192.0.2.9"}
NAMES = {"authority": "host.lab.example.com", "policy": "policy.example.com",
         "warm": "warm.forward.example.com", "negative": "negative.forward.example.com"}
NEGATIVE_ZONE = "forward.example.com"


def usage(pid):
    proc = Path("/proc") / str(pid)
    times = (proc / "stat").read_text().rsplit(")", 1)[1].split()
    memory = {line.split(":")[0]: int(line.split()[1])
              for line in (proc / "status").read_text().splitlines()
              if line.startswith(("VmRSS:", "VmHWM:"))}
    return dict(cpu_ticks=int(times[11]) + int(times[12]), rss_kib=memory["VmRSS"],
                peak_kib=memory["VmHWM"])


def verify(wire, request, kind, max_ttl=60):
    ident, flags, count = struct.unpack_from("!3H", wire)
    name, end = read_name(wire, 12)
    expected_flags = 0x8580 if kind == "authority" else (0x8183 if kind == "negative" else 0x8180)
    require(ident == int.from_bytes(request[:2], "big") and count == 1
            and wire[12:end + 4] == request[12:end + 4]
            and flags == expected_flags, f"invalid {kind} response for {name}: {flags:#06x}")
    answers, authority, additional = record_sections(wire)
    require([(rr.owner, rr.kind, rr.dns_class, rr.ttl, rr.data) for rr in additional] ==
            [("", 41, 1232, 0, b"")], "unexpected EDNS reply")
    if kind == "negative":
        require(not answers and len(authority) == 1, "unexpected negative sections")
        soa = authority[0]
        require((soa.owner, soa.kind, soa.dns_class) == (NEGATIVE_ZONE, 6, 1)
                and 0 < soa.ttl <= 60, "incorrect negative SOA")
        primary, offset = read_name(wire, soa.offset)
        mailbox, offset = read_name(wire, offset)
        require((primary, mailbox) == ("ns." + NEGATIVE_ZONE, "hostmaster." + NEGATIVE_ZONE)
                and offset + 20 == soa.offset + len(soa.data)
                and struct.unpack_from("!5I", wire, offset) == (1, 60, 60, 600, 60),
                "negative SOA data changed")
        return
    require(len(answers) == 1 and not authority, f"unexpected sections for {name}")
    answer = answers[0]
    require((answer.owner, answer.kind, answer.dns_class, answer.data) ==
            (name, 1, 1, socket.inet_aton(ADDRESSES[kind])) and 0 < answer.ttl <= max_ttl,
            f"incorrect {kind} A answer for {name}")



def batch(peer, clients, first, kinds, expected, hold=False, peer_ttl=60):
    require(len(kinds) <= 65536, 'batch exceeds the DNS transaction-ID space')
    pending, allowed, seen, replied = {}, set(), set(), {}
    start = time.monotonic_ns()
    for i, kind in enumerate(kinds, first):
        name = NAMES.get(kind, f"n{i}.forward.example.com")
        ident = i & 0xffff
        wire = query(ident, name, 1, 0x100)
        client = clients[(i - first) % len(clients)]
        pending[ident] = client, kind, wire, time.monotonic_ns()
        if kind == "cold":
            allowed.add(name)
        client.send(wire)
    held = []
    deadline = time.monotonic() + 2
    inputs = [peer, *clients]
    while len(replied) < expected:
        remaining = deadline - time.monotonic()
        require(remaining > 0, f"batch {first}: {len(replied)}/{expected} replies, {len(seen)} peer queries")
        for sock in select.select(inputs, [], [], remaining)[0]:
            if sock is peer:
                wire, remote = peer.recvfrom(4096)
                name, end = read_name(wire, 12)
                require(name in allowed - seen and remote[0] == "127.0.0.1"
                        and wire[end:end + 4] == b"\x00\x01\x00\x01", f"unexpected upstream work for {name}")
                seen.add(name)
                held.append((wire[:2], wire[12:end + 4], remote))
                if not hold or len(held) == expected:
                    if hold:
                        require(not select.select(inputs, [], [], 0.05)[0], "extra work while ingress occupied")
                    for request in held:
                        release(peer, request, ADDRESSES["cold"], peer_ttl)
                    held.clear()
            else:
                wire = sock.recv(4096)
                arrived = time.monotonic_ns()
                ident = int.from_bytes(wire[:2], "big")
                require(ident in pending and ident not in replied, f"unexpected or duplicate reply {ident}")
                client, kind, request, sent = pending[ident]
                require(sock is client, f"reply reached wrong client for {ident}")
                verify(wire, request, kind, peer_ttl if kind == "cold" else 60)
                replied[ident] = (arrived - sent) // 1000
    elapsed = time.monotonic_ns() - start
    require(not held and not select.select(inputs, [], [], 0.05 if hold else 0)[0], "extra traffic after batch")
    cold_names = {read_name(pending[i][2], 12)[0] for i in replied if pending[i][1] == "cold"}
    require(seen == cold_names, "peer work differs from verified cold replies")
    return dict(offered=len(kinds), replies=len(replied), unanswered_ids=sorted(pending.keys() - replied.keys()),
                upstream=len(seen), elapsed_ns=elapsed, latency_us=list(replied.values()))


def run(binary, folder):
    with ExitStack() as stack:
        peer = stack.enter_context(channel())
        configs = {
            "authority": dict(generation=1, zones=zones()[:1]),
            "resolver": dict(views=[dict(clients="127.0.0.0/8", default=target(peer))],
                             limits=dict(workers=160)),
            "blocking": dict(cache_directory="unused", ttl=60, advanced=dict(
                networks=[dict(network="127.0.0.0/8", group="lab")], groups=[dict(
                    name="lab", block=[NAMES["policy"]], response=dict(kind="addresses", ipv4=[ADDRESSES["policy"]]))])),
        }
        args = []
        for feature, config in configs.items():
            path = folder / f"{feature}.json"
            path.write_text(json.dumps(config))
            args.extend([f"--{feature}-config", str(path)])
        proc = stack.enter_context(daemon(binary, "--dns-listen", "127.0.0.1:0", *args))
        address = read_ready(proc)
        clients = [stack.enter_context(channel(f"127.0.0.{i}")) for i in range(1, 11)]
        for client in clients:
            client.connect(address)
        # Prime the single repeated question against the independent peer.
        warm = query(1, NAMES["warm"], 1, 0x100)
        clients[0].send(warm)
        release(peer, hold_query(peer, NAMES["warm"], dnssec_ok=True), ADDRESSES["warm"], 60)
        verify(clients[0].recv(4096), warm, "warm")
        negative = query(2, NAMES["negative"], 1, 0x100)
        clients[0].send(negative)
        release(peer, hold_query(peer, NAMES["negative"], dnssec_ok=True), "", 60,
                kind="nxdomain", zone=NEGATIVE_ZONE)
        verify(clients[0].recv(4096), negative, "negative")

        results = []
        ident = 3
        for scenario in [*ADDRESSES, "negative", "mixed", "single", "distributed", "recovery"]:
            before = usage(proc.pid)
            rows = []
            if scenario in ("single", "distributed"):
                single = scenario == "single"
                limit = 16 if single else 128
                for offered in (limit - 1, limit, limit + 1):
                    rows.append(batch(peer, clients[:1] if single else clients, ident,
                                      ["cold"] * offered, min(offered, limit), hold=True))
                    ident += offered
            else:
                kinds = (["authority", "policy", "warm", "negative", "cold",
                          "authority", "policy", "cold"] if scenario == "mixed" else [scenario] * 8)
                if scenario == "recovery":
                    kinds = ["cold"]
                for _ in range(1 if scenario == "recovery" else 16):
                    rows.append(batch(peer, clients[:1], ident, kinds, len(kinds)))
                    ident += len(kinds)
            after = usage(proc.pid)
            results.append(dict(scenario=scenario, batches=rows, cpu_ticks=after["cpu_ticks"] - before["cpu_ticks"],
                                rss_start_kib=before["rss_kib"], rss_end_kib=after["rss_kib"],
                                process_peak_kib=after["peak_kib"]))
        return dict(clock_ticks_per_second=os.sysconf("SC_CLK_TCK"), resolver_workers=160, scenarios=results)
