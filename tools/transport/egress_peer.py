#!/usr/bin/env python3
"""Record actual DNS peer endpoints and compare the Q031 test sequence."""
import asyncio
from collections import Counter
import copy
import ipaddress
import json
from pathlib import Path
import ssl
import struct
import sys
import time


PLAIN = 54040
DOT = 54042
LAB = (
    (1000, "192.0.2.200", "192.0.2.10", "192.0.2.11"),
    (2000, "2001:db8:31::200", "2001:db8:31::10", "2001:db8:31::11"),
)


def dns_reply(packet):
    if len(packet) < 12:
        raise ValueError("incomplete DNS header")
    identifier = int.from_bytes(packet[:2], "big")
    label = str(identifier).encode("ascii")
    expected = b"\x01\0\0\x01" + b"\0" * 6 + bytes([len(label)]) + label + b"\x07example\0\0\x01\0\x01"
    if packet[2:] != expected:
        raise ValueError(f"unrecognised DNS question for ID {identifier}")
    return identifier, packet[:2] + b"\x81" + packet[3:]


async def serve(record):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(record / "cert.pem", record / "key.pem")
    tls.set_alpn_protocols(["dot"])
    with (record / "peer.jsonl").open("x", encoding="utf-8", buffering=1) as trace:
        connection_id = 0

        def observe(event, protocol, connection, src, dst, query=None):
            trace.write(json.dumps({
                "event": event, "protocol": protocol, "connection": connection,
                "source": src[0], "source_port": src[1], "listener": dst[0],
                "listener_port": dst[1], "query_id": query, "observed_ns": time.monotonic_ns(),
            }) + "\n")

        class DatagramPeer(asyncio.DatagramProtocol):
            def connection_made(self, transport):
                self.transport = transport
                self.listener = transport.get_extra_info("sockname")

            def datagram_received(self, packet, src):
                identifier, reply = dns_reply(packet)
                observe("query", "udp", None, src, self.listener, identifier)
                self.transport.sendto(reply, src)

        def session(protocol):
            async def handle(reader, writer):
                nonlocal connection_id
                connection_id += 1
                connection = connection_id
                src = writer.get_extra_info("peername")
                dst = writer.get_extra_info("sockname")
                observe("accept", protocol, connection, src, dst)
                try:
                    while True:
                        size = struct.unpack("!H", await reader.readexactly(2))[0]
                        if size > 512:
                            raise ValueError(f"unexpected test frame size {size}")
                        identifier, reply = dns_reply(await reader.readexactly(size))
                        observe("query", protocol, connection, src, dst, identifier)
                        writer.write(struct.pack("!H", len(reply)) + reply)
                        await writer.drain()
                except asyncio.IncompleteReadError as error:
                    if error.partial:
                        raise ValueError("incomplete DNS frame") from error
                finally:
                    writer.close()
                    await writer.wait_closed()
            return handle

        loop = asyncio.get_running_loop()
        datagrams, listeners = [], []
        for _, listen, _, _ in LAB:
            transport, _ = await loop.create_datagram_endpoint(DatagramPeer, local_addr=(listen, PLAIN))
            datagrams.append(transport)
            listeners.append(await asyncio.start_server(session("tcp"), listen, PLAIN))
            listeners.append(await asyncio.start_server(session("dot"), listen, DOT, ssl=tls))
        (record / "ready").touch(exist_ok=False)
        await asyncio.gather(*(listener.serve_forever() for listener in listeners))


def expectations():
    result = {}
    pattern = (
        ("tcp", "initial"), ("udp", "initial"), ("dot", "initial"),
        ("tcp", "reused"), ("dot", "reused"),
        ("udp", "fresh"), ("tcp", "fresh"), ("dot", "fresh"),
        ("udp", "unset"), ("tcp", "unset"), ("dot", "unset"),
        ("udp", "restored"), ("tcp", "restored"), ("dot", "restored"),
        ("udp", "restart"), ("tcp", "restart"), ("dot", "restart"),
    )
    for base, listener, a, b in LAB:
        for index, (protocol, phase) in enumerate(pattern, 1):
            use_a = phase in {"initial", "reused", "unset"}
            result[base + index] = {
                "protocol": protocol,
                "source": a if use_a else b,
                "phase": phase,
                "listener": listener,
                "listener_port": DOT if protocol == "dot" else PLAIN,
            }
    return result


def compare(rows):
    expected = expectations()
    queries = {}
    connections = {}
    for entry in rows:
        number = entry["connection"]
        if entry["event"] == "accept":
            if number is None or number in connections:
                raise ValueError(f"invalid or duplicate connection ID {number}")
            connections[number] = entry
        elif entry["event"] == "query":
            identifier = entry["query_id"]
            if identifier in queries:
                raise ValueError(f"duplicate query observation for {identifier}")
            queries[identifier] = entry
        else:
            raise ValueError(f"unrecognised observation {entry['event']}")
    if queries.keys() != expected.keys():
        raise ValueError(f"observed unexpected query coverage {sorted(queries.keys() ^ expected.keys())}")
    for identifier, want in expected.items():
        seen = queries[identifier]
        for field in ("protocol", "source", "listener", "listener_port"):
            if seen[field] != want[field]:
                raise ValueError(f"query {identifier} {field} expected {want[field]}, observed {seen[field]}")
        number = seen["connection"]
        source_port = seen["source_port"]
        if not 0 < source_port <= 65535:
            raise ValueError(f"invalid port for query {identifier}")
        if want["protocol"] == "udp":
            if number is not None:
                raise ValueError(f"unexpected connection for datagram {identifier}")
            continue
        established = connections.get(number)
        if established is None:
            raise ValueError(f"query {identifier} has no peer accept observation")
        for field in ("protocol", "source", "source_port", "listener", "listener_port"):
            if seen[field] != established[field]:
                raise ValueError(f"query {identifier} {field} differs from accepted connection")
        if seen["observed_ns"] < established["observed_ns"]:
            raise ValueError(f"query {identifier} precedes its connection")

    for base, listener, _, _ in LAB:
        for initial, reused, fresh, unset, restored, restart in ((1, 4, 7, 10, 13, 16), (3, 5, 8, 11, 14, 17)):
            observed = [queries[base + i]["connection"] for i in (initial, reused, fresh, unset, restored, restart)]
            if observed[0] != observed[1] or len(set(observed)) != 5:
                raise ValueError(f"wrong reuse sequence on {listener} for query {base + initial}")
    accepted = {entry["connection"] for entry in queries.values() if entry["connection"] is not None}
    if accepted != connections.keys():
        raise ValueError("unexpected accepted connection without a correlated query")
    return queries, connections


def report(record):
    rows = [json.loads(line) for line in (record / "peer.jsonl").read_text().splitlines()]
    queries, connections = compare(rows)
    changed = copy.deepcopy(rows)
    fresh = next(entry for entry in changed if entry["query_id"] == 1007)
    fresh["source"] = "192.0.2.10"
    try:
        compare(changed)
    except ValueError as error:
        if str(error) != "query 1007 source expected 192.0.2.11, observed 192.0.2.10":
            raise
        negative = str(error)
    else:
        raise ValueError("copied fresh TCP source mutation was accepted")
    summary = {
        "cases": ["S03-EGRESS-001", "S03-EGRESS-002"],
        "observed_queries": len(queries),
        "accepted_connections": len(connections),
        "queries_by_protocol": dict(Counter(entry["protocol"] for entry in queries.values())),
        "queries_by_family": dict(Counter(ipaddress.ip_address(entry["listener"]).version for entry in queries.values())),
        "negative_control": negative,
    }
    (record / "comparison.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary))
    print(record)


if __name__ == "__main__":
    operation, destination = sys.argv[1:]
    if operation == "serve":
        asyncio.run(serve(Path(destination)))
    elif operation == "compare":
        report(Path(destination))
    else:
        raise SystemExit(f"unknown operation {operation}")
