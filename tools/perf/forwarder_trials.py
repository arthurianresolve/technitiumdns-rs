"""Loopback S05 live cache eviction and query-specific retry trials."""
import argparse
import json
import select
import socket
import struct
import tempfile
import time
from pathlib import Path

from check_route_limits import LOCAL, daemon
from profile_forwarding_tls import percentile, query_wire, read_name, read_ready, record_sections, reply_for, sha256, verify_reply


def udp():
    sock = socket.socket(type=socket.SOCK_DGRAM)
    sock.bind((LOCAL, 0))
    sock.settimeout(3)
    return sock


def endpoint(sock):
    address, port = sock.getsockname()
    return f"{address}:{port}"


def peer_query(peer, query):
    packet, source = peer.recvfrom(65535)
    end = read_name(packet, 12)[1] + 4
    if packet[12:end] != query[12:]:
        raise ValueError("unexpected upstream question")
    return packet, source


def cache_trial(binary, sieve):
    with udp() as peer, udp() as client, daemon(
        binary, "--dns-listen", LOCAL + ":0", "--upstream-udp", endpoint(peer),
        "--forwarder-cache-entries", "64", *(["--forwarder-cache-sieve"] if sieve else []),
    ) as process:
        listener = read_ready(process)
        return dict(policy="sieve" if sieve else "fifo", binary_sha256=sha256(binary),
                    **cache_traffic(peer, client, listener, process.pid))


def cache_traffic(peer, client, listener, pid):
    phases = {
        "prime": list(range(32)),
        "pressure": [(32 + i // 4 if i % 4 == 3 else (i - i // 4) % 32) for i in range(4096)],
        "recovery": list(range(32)) * 4,
    }
    phase_results = {}
    transaction = 0
    for phase, trace in phases.items():
        timings = []
        hot_calls = cold_calls = 0
        for key in trace:
            transaction += 1
            query = struct.pack("!H", transaction) + query_wire(key)[2:]
            started = time.monotonic_ns()
            client.sendto(query, listener)
            ready, _, _ = select.select([client, peer], [], [], 3)
            if peer in ready:
                packet, source = peer_query(peer, query)
                peer.sendto(reply_for(packet), source)
                if key < 32:
                    hot_calls += 1
                else:
                    cold_calls += 1
            response, origin = client.recvfrom(4096)
            timings.append((time.monotonic_ns() - started) // 1000)
            assert origin == listener
            verify_reply(query, response)
        phase_results[phase] = dict(answers=len(trace), hot_peer_calls=hot_calls,
                                    unique_peer_calls=cold_calls, p99_us=percentile(timings, 0.99))
    assert not select.select([client, peer], [], [], 0.05)[0]
    assert phase_results["prime"]["hot_peer_calls"] == 32
    assert phase_results["pressure"]["unique_peer_calls"] == 1024
    assert phase_results["recovery"]["unique_peer_calls"] == 0
    hwm = next(line for line in Path(f"/proc/{pid}/status").read_text().splitlines()
               if line.startswith("VmHWM:"))
    return dict(phases=phase_results, peak_rss_kib=int(hwm.split()[1]))


def pair_config(a, b):
    return {
            "networkGroupMap": {LOCAL + "/32": "one", "127.0.0.2/32": "two"},
            "forwarders": [{"name": "pair", "forwarderProtocol": "Udp", "dnssecValidation": False,
                            "forwarderAddresses": [endpoint(a), endpoint(b)]}],
            "groups": [{"name": group, "forwardings": [{"domains": ["profile.example"], "forwarders": ["pair"]}]}
                       for group in ("one", "two")],
    }


def failure_trial(binary, enabled):
    with udp() as a, udp() as b, udp() as client, socket.socket(type=socket.SOCK_DGRAM) as other, tempfile.TemporaryDirectory() as tmp:
        other.bind(("127.0.0.2", 0))
        other.settimeout(3)
        config = Path(tmp) / "forward.json"
        config.write_text(json.dumps(pair_config(a, b)))
        with daemon(binary, "--dns-listen", LOCAL + ":0", "--forwarding-config", str(config),
                    *(["--forwarder-question-backoff"] if enabled else [])) as process:
            listener = read_ready(process)
            return dict(enabled=enabled, rows=failure_traffic(a, b, client, other, listener, enabled))


def failure_traffic(a, b, client, other, listener, enabled, *, reference=False):
    rows = []
    def lookup(label, sock, key, expect_a, winning_peer):
        query = struct.pack("!H", 100 + len(rows)) + query_wire(key)[2:]
        started = time.monotonic_ns()
        sock.sendto(query, listener)
        ready, _, _ = select.select([b, sock], [], [], 3)
        cache_hit = reference and sock in ready and b not in ready
        if not cache_hit:
            b_packet, b_src = peer_query(b, query)
            if expect_a:
                a_packet, a_src = peer_query(a, query)
                if winning_peer == "b":
                    end = read_name(a_packet, 12)[1] + 4
                    error = a_packet[:2] + struct.pack("!HHHHH", 0x8182, 1, 0, 0, 0) + a_packet[12:end]
                    a.sendto(error, a_src)
                    time.sleep(0.01)
            if winning_peer == "a":
                winner, packet, src = a, a_packet, a_src
            else:
                winner, packet, src = b, b_packet, b_src
            answer = bytearray(reply_for(packet))
            struct.pack_into("!I", answer, len(answer) - 10, 0)
            winner.sendto(answer, src)
        response, origin = sock.recvfrom(4096)
        elapsed_us = (time.monotonic_ns() - started) // 1000
        assert origin == listener
        verify_reply(query, response, min_ttl=0, max_ttl=60 if reference else 0)
        ttl = record_sections(response)[0][0].ttl
        assert not select.select([a, b, sock], [], [], 0.06)[0], label
        rows.append(dict(step=label, key=key, view=sock.getsockname()[0], peer_a=int(expect_a and not cache_hit),
                         peer_b=int(not cache_hit), winner=None if cache_hit else winning_peer, ttl=ttl, elapsed_us=elapsed_us))

    lookup("record SERVFAIL", client, 1, True, "b")
    lookup("same question", client, 1, not enabled, "b")
    lookup("different question", client, 2, True, "a")
    lookup("different view", other, 1, True, "a")
    # Withhold B's answer. A must still get an opportunity within the caller's deadline.
    lookup("sibling silent", client, 1, True, "a")
    lookup("success clears delay", client, 1, True, "b")
    time.sleep(1.05)
    lookup("retry interval expired", client, 1, True, "a")
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--baseline", type=Path, help="FIFO comparison binary (defaults to --binary)")
    args = parser.parse_args()
    if not __debug__ or {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise RuntimeError("run with assertions in a loopback-only network namespace")
    baseline = args.baseline or args.binary
    runs = []
    for order in [(False, True), (True, False)] * 2:
        for sieve in order:
            runs.append(cache_trial(args.binary if sieve else baseline, sieve))
    fifo = [run["phases"]["pressure"]["hot_peer_calls"] for run in runs if run["policy"] == "fifo"]
    sieve = [run["phases"]["pressure"]["hot_peer_calls"] for run in runs if run["policy"] == "sieve"]
    assert fifo == [736] * 4 and sieve == [0] * 4
    print(json.dumps(dict(cache=runs, backoff=[failure_trial(baseline, False), failure_trial(args.binary, True)]),
                     indent=2))


if __name__ == "__main__":
    main()
