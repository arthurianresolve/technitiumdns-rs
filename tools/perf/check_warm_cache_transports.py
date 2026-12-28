"""Check warm-cache peer silence over TCP, DoT, DoH/2 and DoQ in two views."""

import argparse
import asyncio
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import tempfile
import time

from check_warm_cache import NEGATIVE, POSITIVE, Peer, direct_peer_query, peer_snapshot, question, verify_answer
from profile_forwarding_tls import git, read_ready

LOCAL = "127.0.0.1"
PEER_ADDRESSES = {"view-a": "127.0.0.11", "view-b": "127.0.0.12"}
CLIENT_ADDRESSES = {"view-a": "127.0.0.2", "view-b": "127.0.0.3"}
TRANSPORTS = ("tcp", "dot", "doh2", "doq")
NAMES = (POSITIVE, NEGATIVE)


def sha256(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def digest(value):
    return (isinstance(value, str) and len(value) == 64 and
            all(char in "0123456789abcdef" for char in value))


def exact(stream, length):
    value = bytearray()
    while len(value) < length:
        part = stream.recv(length - len(value))
        if not part:
            raise EOFError("DNS stream closed before the complete frame")
        value.extend(part)
    return bytes(value)


def inject_peer(peer, name, identifier):
    with socket.socket(type=socket.SOCK_DGRAM) as client:
        client.settimeout(3)
        direct_peer_query(client, peer, name, identifier)


@contextmanager
def stream_client(source, endpoint, cert=None):
    raw = socket.create_connection(endpoint, timeout=3, source_address=(source, 0))
    raw.settimeout(3)
    wrapped = raw
    try:
        if cert is not None:
            context = ssl.create_default_context(cafile=str(cert))
            context.set_alpn_protocols(["dot"])
            wrapped = context.wrap_socket(raw, server_hostname="localhost")
        yield wrapped
    finally:
        wrapped.close()
        if wrapped is not raw:
            raw.close()


def stream_exchange(client, query, name):
    client.sendall(len(query).to_bytes(2, "big") + query)
    length = int.from_bytes(exact(client, 2), "big")
    return verify_answer(query, exact(client, length), client.getpeername(), client.getpeername(), name)


def doh2_exchange(source, endpoint, cert, query, name, folder, index):
    request_path = folder / f"request-{index}.wire"
    response_path = folder / f"response-{index}.wire"
    request_path.write_bytes(query)
    command = [
        "curl", "--silent", "--show-error", "--http2", "--cacert", str(cert),
        "--interface", source, "--resolve", f"localhost:{endpoint[1]}:{endpoint[0]}",
        "--output", str(response_path), "--write-out", "%{http_version} %{http_code}",
        "--header", "content-type: application/dns-message",
        "--header", "accept: application/dns-message",
        "--data-binary", "@" + str(request_path),
        f"https://localhost:{endpoint[1]}/dns-query",
    ]
    result = subprocess.run(command, capture_output=True, text=True, timeout=10,
                            env=os.environ | {"NO_PROXY": "localhost,127.0.0.1", "no_proxy": "localhost,127.0.0.1"})
    if result.returncode:
        raise ValueError(f"curl DoH/2 failed: {result.stderr.strip()}")
    if result.stdout.strip() != "2 200":
        raise ValueError(f"DoH/2 negotiated an unexpected response: {result.stdout!r}")
    return verify_answer(query, response_path.read_bytes(), (LOCAL, endpoint[1]), (LOCAL, endpoint[1]), name)


@contextmanager
def doq_client(source, endpoint, cert):
    loop = asyncio.new_event_loop()
    try:
        client = loop.run_until_complete(DoqClient.open(loop, source, endpoint, cert))
        try:
            yield lambda query, name: loop.run_until_complete(client.exchange(query, name))
        finally:
            loop.run_until_complete(client.close())
    finally:
        loop.close()


class DoqClient:
    def __init__(self, loop, transport, protocol):
        self.loop = loop
        self.transport = transport
        self.protocol = protocol

    @classmethod
    async def open(cls, loop, source, endpoint, cert):
        from aioquic.asyncio import QuicConnectionProtocol
        from aioquic.quic.configuration import QuicConfiguration
        from aioquic.quic.connection import QuicConnection

        config = QuicConfiguration(is_client=True, alpn_protocols=["doq"])
        config.load_verify_locations(cafile=str(cert))
        config.server_name = "localhost"
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind((source, 0))
        connection = QuicConnection(configuration=config)
        try:
            transport, protocol = await loop.create_datagram_endpoint(
                lambda: QuicConnectionProtocol(connection), sock=sock)
            protocol.connect(endpoint)
            await asyncio.wait_for(protocol.wait_connected(), timeout=5)
            return cls(loop, transport, protocol)
        except BaseException:
            sock.close()
            raise

    async def exchange(self, query, name):
        reader, writer = await self.protocol.create_stream()
        writer.write(len(query).to_bytes(2, "big") + query)
        writer.write_eof()
        await writer.drain()
        prefix = await asyncio.wait_for(reader.readexactly(2), timeout=5)
        length = int.from_bytes(prefix, "big")
        reply = await asyncio.wait_for(reader.readexactly(length), timeout=5)
        return verify_answer(query, reply, (LOCAL, 0), (LOCAL, 0), name)

    async def close(self):
        self.protocol.close()
        await asyncio.wait_for(self.protocol.wait_closed(), timeout=5)
        self.transport.close()


def exchange_row(transport, peers, client_address, listener, name, view, count, first_id,
                 inject_peer_query, expected_peers, cert, folder):
    before = peer_snapshot(peers)
    if before != expected_peers:
        raise ValueError(f"{view}/{name} warm-up peer observations differ: {before}")
    samples = []
    session = None
    if transport in ("tcp", "dot"):
        session = stream_client(client_address, listener, cert if transport == "dot" else None)
    try:
        stream = session.__enter__() if session is not None else None
        for offset in range(count):
            sample_before = peer_snapshot(peers)
            if sample_before != expected_peers:
                raise ValueError(f"peer counts changed before {transport}/{view}/{name} sample {offset}: {sample_before}")
            identifier = first_id + offset
            query = question(name, identifier)
            started = time.perf_counter_ns()
            if transport == "doh2":
                ttl = doh2_exchange(client_address, listener, cert, query, name, folder, identifier)
            else:
                ttl = stream_exchange(stream, query, name)
            elapsed_ns = time.perf_counter_ns() - started
            if inject_peer_query and offset == count // 2:
                inject_peer(peers[view], name, first_id + count)
            sample_after = peer_snapshot(peers)
            if sample_after != sample_before:
                raise ValueError(f"timed {transport}/{view}/{name} sample {offset} reached peer: before={sample_before} after={sample_after}")
            samples.append(dict(sample_index=offset, query_id=identifier, elapsed_ns=elapsed_ns, remaining_ttl=ttl,
                                view=view, transport=transport, binary_sha256=peers[view].binary_sha256,
                                peer_before=sample_before, peer_after=sample_after))
    finally:
        if session is not None:
            session.__exit__(None, None, None)
    time.sleep(0.1)
    after = peer_snapshot(peers)
    if after != before:
        raise ValueError(f"timed {transport}/{view}/{name} row reached peer: before={before} after={after}")
    return dict(name=name, warm_queries=count, elapsed_ns=sum(row["elapsed_ns"] for row in samples),
                view=view, transport=transport, binary_sha256=peers[view].binary_sha256,
                peer_before=before, peer_after=after, samples=samples)


def doq_exchange_row(peers, client_address, endpoint, name, view, count, first_id,
                     inject_peer_query, expected_peers, cert):
    before = peer_snapshot(peers)
    if before != expected_peers:
        raise ValueError(f"{view}/{name} warm-up peer observations differ: {before}")
    samples = []
    with doq_client(client_address, endpoint, cert) as exchange:
        for offset in range(count):
            sample_before = peer_snapshot(peers)
            if sample_before != expected_peers:
                raise ValueError(f"peer counts changed before doq/{view}/{name} sample {offset}: {sample_before}")
            identifier = 0
            query = question(name, identifier)
            started = time.perf_counter_ns()
            ttl = exchange(query, name)
            elapsed_ns = time.perf_counter_ns() - started
            if inject_peer_query and offset == count // 2:
                inject_peer(peers[view], name, first_id + count)
            sample_after = peer_snapshot(peers)
            if sample_after != sample_before:
                raise ValueError(f"timed doq/{view}/{name} sample {offset} reached peer: before={sample_before} after={sample_after}")
            samples.append(dict(sample_index=offset, query_id=identifier, elapsed_ns=elapsed_ns, remaining_ttl=ttl,
                                view=view, transport="doq", binary_sha256=peers[view].binary_sha256,
                                peer_before=sample_before, peer_after=sample_after))
    time.sleep(0.1)
    after = peer_snapshot(peers)
    if after != before:
        raise ValueError(f"timed doq/{view}/{name} row reached peer: before={before} after={after}")
    return dict(name=name, warm_queries=count, elapsed_ns=sum(row["elapsed_ns"] for row in samples),
                view=view, transport="doq", binary_sha256=peers[view].binary_sha256,
                peer_before=before, peer_after=after, samples=samples)


def certificate(folder):
    cert, key = folder / "server.pem", folder / "server.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                    "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                    "-addext", "basicConstraints=critical,CA:FALSE", "-addext",
                    "extendedKeyUsage=serverAuth", "-keyout", str(key), "-out", str(cert)],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    return cert, key


def run_transport(binary, transport, count, inject_peer_query, binary_hash, cert, key, work):
    peers = {view: Peer(binary_hash, address) for view, address in PEER_ADDRESSES.items()}
    try:
        forwarders = [{"name": f"peer-{view}", "forwarderProtocol": "Udp",
                       "forwarderAddresses": [f"{peer.socket.getsockname()[0]}:{peer.socket.getsockname()[1]}"],
                       "dnssecValidation": False}
                      for view, peer in peers.items()]
        groups = [{"name": view, "forwardings": [{"domains": list(NAMES), "forwarders": [f"peer-{view}"]}]}
                  for view in peers]
        config = work / f"{transport}.json"
        config.write_text(json.dumps({"networkGroupMap": {f"{address}/32": view
                                                           for view, address in CLIENT_ADDRESSES.items()},
                                      "forwarders": forwarders, "groups": groups}))
        args = [str(binary), "--admin-listen", LOCAL + ":0", "--dns-listen", LOCAL + ":0",
                "--forwarding-config", str(config)]
        listener_name = {"tcp": "DNS", "dot": "DoT", "doh2": "DoH2", "doq": "DoQ"}[transport]
        if transport != "tcp":
            args.extend(["--tls-cert", str(cert), "--tls-key", str(key)])
            args.extend({"dot": ["--dot-listen", LOCAL + ":0"],
                         "doh2": ["--doh2-listen", LOCAL + ":0"],
                         "doq": ["--doq-listen", LOCAL + ":0"]}[transport])
        with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1) as daemon:
            try:
                try:
                    endpoint = read_ready(daemon, listener_name.encode("ascii"))
                except (RuntimeError, TimeoutError) as error:
                    details = daemon.stderr.read() if daemon.poll() is not None else ""
                    raise RuntimeError(f"{transport} listener failed: {error}; {details.strip()}") from error
                warmed = {view: {name: 0 for name in NAMES} for view in peers}
                for view, client_address in CLIENT_ADDRESSES.items():
                    for name in NAMES:
                        query = question(name, 0 if transport == "doq" else
                                         1 + list(CLIENT_ADDRESSES).index(view) * 2 + NAMES.index(name))
                        if transport == "doq":
                            with doq_client(client_address, endpoint, cert) as exchange:
                                exchange(query, name)
                        elif transport == "doh2":
                            with tempfile.TemporaryDirectory(prefix="tdns-warm-doh2-") as temporary:
                                doh2_exchange(client_address, endpoint, cert, query, name, Path(temporary), 1)
                        else:
                            with stream_client(client_address, endpoint, cert if transport == "dot" else None) as stream:
                                stream_exchange(stream, query, name)
                        warmed[view][name] += 1
                        if peer_snapshot(peers) != warmed:
                            raise ValueError(f"{transport}/{view}/{name} warm-up selected unexpected peers")
                rows = []
                row_index = 0
                for view, client_address in CLIENT_ADDRESSES.items():
                    for name in NAMES:
                        first_id = 10 + list(TRANSPORTS).index(transport) * 4 * (count + 1) + row_index * (count + 1)
                        expected = warmed
                        if transport == "doq":
                            row = doq_exchange_row(peers, client_address, endpoint, name, view, count,
                                                   first_id, inject_peer_query and row_index == 0,
                                                   expected, cert)
                        else:
                            with tempfile.TemporaryDirectory(prefix="tdns-warm-row-") as temporary:
                                row = exchange_row(transport, peers, client_address, endpoint, name, view,
                                                   count, first_id, inject_peer_query and row_index == 0,
                                                   expected, cert, Path(temporary))
                        rows.append(row)
                        row_index += 1
                return rows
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


def validate_report(report, *, candidate_commit, binary_sha256, harness_sha256):
    if (report.get("schema") != 1 or report.get("case") != "S15-IO-001" or
            report.get("candidate_commit") != candidate_commit or
            report.get("binary_sha256") != binary_sha256 or
            report.get("harness_sha256") != harness_sha256 or
            not digest(report.get("certificate_sha256")) or
            report.get("transports") != list(TRANSPORTS) or
            report.get("views") != list(CLIENT_ADDRESSES)):
        raise ValueError("warm-cache transport report identity differs")
    rows = report.get("rows")
    expected_keys = {(transport, view, name) for transport in TRANSPORTS
                     for view in CLIENT_ADDRESSES for name in NAMES}
    if not isinstance(rows, list) or len(rows) != len(expected_keys):
        raise ValueError("warm-cache transport row inventory differs")
    seen = set()
    ids = set()
    for row in rows:
        key = (row.get("transport"), row.get("view"), row.get("name"))
        if key not in expected_keys or key in seen:
            raise ValueError("warm-cache transport row is duplicated or unexpected")
        seen.add(key)
        samples = row.get("samples")
        count = row.get("warm_queries")
        if type(count) is not int or count < 2 or not isinstance(samples, list) or len(samples) != count:
            raise ValueError(f"warm-cache transport sample count differs: {key}")
        peer_counts = {view: {name: 1 for name in NAMES} for view in CLIENT_ADDRESSES}
        if row.get("peer_before") != peer_counts or row.get("peer_after") != peer_counts:
            raise ValueError(f"warm-cache transport peer boundary differs: {key}")
        elapsed = 0
        for sample_index, sample in enumerate(samples):
            if (sample.get("transport"), sample.get("view")) != key[:2] or sample.get("binary_sha256") != binary_sha256:
                raise ValueError(f"warm-cache transport sample identity differs: {key}")
            if sample.get("sample_index") != sample_index:
                raise ValueError(f"warm-cache transport sample order differs: {key}")
            if type(sample.get("query_id")) is not int:
                raise ValueError(f"warm-cache transport query ID is missing: {key}")
            if key[0] == "doq":
                if sample["query_id"] != 0:
                    raise ValueError(f"DoQ query ID must be zero: {key}")
            else:
                if sample["query_id"] in ids:
                    raise ValueError(f"warm-cache transport query IDs are reused: {key}")
                ids.add(sample["query_id"])
            if type(sample.get("remaining_ttl")) is not int or not 1 <= sample["remaining_ttl"] <= 60:
                raise ValueError(f"warm-cache transport TTL is invalid: {key}")
            if (sample.get("peer_before") != peer_counts or sample.get("peer_after") != peer_counts):
                raise ValueError(f"warm-cache transport peer changed during a sample: {key}")
            if type(sample.get("elapsed_ns")) is not int or sample["elapsed_ns"] <= 0:
                raise ValueError(f"warm-cache transport timing is invalid: {key}")
            elapsed += sample["elapsed_ns"]
        if row.get("elapsed_ns") != elapsed:
            raise ValueError(f"warm-cache transport total differs: {key}")
    return len(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("daemon", type=Path)
    parser.add_argument("--queries", type=int, default=100)
    parser.add_argument("--inject-peer-query", action="store_true")
    args = parser.parse_args()
    if not 2 <= args.queries <= 16382:
        parser.error("--queries must be between 2 and 16382")
    binary = args.daemon.resolve()
    binary_hash = sha256(binary)
    links = subprocess.check_output(["ip", "-j", "link"], text=True)
    if [row["ifname"] for row in json.loads(links)] != ["lo"]:
        raise ValueError("warm-cache transport run requires a loopback-only namespace")
    if any(json.loads(subprocess.check_output(["ip", "-j", family, "route"], text=True))
           for family in ("-4", "-6")):
        raise ValueError("warm-cache transport run requires no external routes")
    with tempfile.TemporaryDirectory(prefix="tdns-warm-transports-") as temporary:
        folder = Path(temporary)
        cert, key = certificate(folder)
        rows = []
        for transport in TRANSPORTS:
            rows.extend(run_transport(binary, transport, args.queries, args.inject_peer_query,
                                      binary_hash, cert, key, folder))
        report = dict(schema=1, case="S15-IO-001", candidate_commit=git("rev-parse", "HEAD"),
                      binary_sha256=binary_hash,
                      harness_sha256=sha256(Path(__file__)),
                      certificate_sha256=sha256(cert), transports=list(TRANSPORTS),
                      views=list(CLIENT_ADDRESSES), rows=rows)
        validate_report(report, candidate_commit=git("rev-parse", "HEAD"),
                        binary_sha256=binary_hash, harness_sha256=sha256(Path(__file__)))
        print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
