#!/usr/bin/env python3
"""Capture/replay Q046 native quiescence conditions in release tdnsd."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import queue
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/reference"))

from runtime_source import objects, same_runtime_source  # noqa: E402
from verify_q046_shutdown_live import validate_report as validate_shutdown_manifest  # noqa: E402


TOOLCHAIN = "nightly-2026-11-09"
FLAGS = "-C instrument-coverage -Z coverage-options=condition"
SHUTDOWN_TOOLCHAIN = "1.99.1"
SHUTDOWN_FLAGS = "-C instrument-coverage -Z coverage-options=condition"
SHUTDOWN_BUILD_COMMAND = (
    "cargo", f"+{SHUTDOWN_TOOLCHAIN}", "rustc", "--release", "--locked", "--offline",
    "--message-format=json",
    "-p", "tdnsd", "--bin", "tdnsd", "--", *SHUTDOWN_FLAGS.split(),
)
BUILD_COMMAND = (
    "cargo", f"+{TOOLCHAIN}", "build", "--release", "--locked", "--offline",
    "-p", "tdnsd", "--bin", "tdnsd",
)
CONFIGURATION = "Linux x86_64; default features; optimized release; isolated nightly condition instrumentation"
NATIVE_SOURCE = Path("crates/tdns-resolver/src/native_sockets.rs")
DAEMON_SOURCE = Path("crates/tdnsd/src/main.rs")
SCHEMA = "technitiumdns-rs.q046-native-quiescence-release.v1"
SHUTDOWN_SCHEMA = "technitiumdns-rs.q046-native-quiescence-shutdown.v2"
SHUTDOWN_BUILD_SCHEMA = "technitiumdns-rs.q046-native-quiescence-shutdown-build.v1"
BUILD_ENV_KEYS = ("PATH", "HOME", "CARGO_HOME", "RUSTUP_HOME", "TMPDIR")
REPORT_FIELDS = ("udp_sockets", "tcp_streams", "tcp_connecting")
CASE_FIELDS = {
    "zero": (0, 0, 0),
    "udp_owner": (1, 0, 0),
    "tcp_stream": (0, 1, 0),
    "tcp_connecting": (0, 0, 1),
    "shutdown_tcp_connecting": (0, 0, 1),
}


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def sha(path: Path) -> str:
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def captured_collector_sha(commit: str) -> str:
    path = Path(__file__).resolve().relative_to(ROOT).as_posix()
    source = subprocess.check_output(["git", "show", f"{commit}:{path}"], cwd=ROOT)
    return hashlib.sha256(source).hexdigest()


def git(*args: str) -> str:
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()


def clean_runtime_source() -> None:
    dirty = subprocess.check_output(
        ["git", "status", "--porcelain", "--untracked-files=all", "--",
         "crates", "vendor", "Cargo.toml", "Cargo.lock", "rust-toolchain.toml", ".cargo"],
        cwd=ROOT, text=True,
    ).strip()
    require(not dirty, "runtime source is dirty; capture from a clean committed runtime")


def llvm_tools() -> Path:
    sysroot = subprocess.check_output(
        ["rustc", f"+{TOOLCHAIN}", "--print", "sysroot"], cwd=ROOT, text=True,
    ).strip()
    tools = Path(sysroot) / "lib/rustlib/x86_64-unknown-linux-gnu/bin"
    require((tools / "llvm-profdata").is_file() and (tools / "llvm-cov").is_file(),
            "nightly LLVM coverage tools are missing")
    return tools


def shutdown_llvm_tools() -> Path:
    sysroot = subprocess.check_output(
        ["rustc", f"+{SHUTDOWN_TOOLCHAIN}", "--print", "sysroot"], cwd=ROOT, text=True,
    ).strip()
    tools = Path(sysroot) / "lib/rustlib/x86_64-unknown-linux-gnu/bin"
    require((tools / "llvm-profdata").is_file() and (tools / "llvm-cov").is_file(),
            "Rust 1.99.1 LLVM coverage tools are missing")
    return tools


def wire_query(identifier: int, label: bytes) -> bytes:
    qname = bytes((len(label),)) + label + b"\x08resource\x07example\x03com\x00"
    return struct.pack("!HHHHHH", identifier, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)


def truncated_reply(query: bytes) -> bytes:
    return query[:2] + struct.pack("!HHHHH", 0x8380, 1, 0, 0, 0) + query[12:]


def refusal_reply(query: bytes) -> bytes:
    return query[:2] + struct.pack("!HHHHH", 0x8182, 1, 0, 0, 0) + query[12:]


def same_question(left: bytes, right: bytes) -> bool:
    # Resolver backends may normalize request flags or add EDNS while keeping
    # a randomized upstream transaction ID and the exact question bytes.
    return len(left) >= 12 + len(right[12:]) and left[12:12 + len(right[12:])] == right[12:]


def parse_resource(line: str) -> tuple[int, int, int]:
    require(line.startswith("native_socket_ownership version=1 "), "native owner report missing")
    fields = dict(token.split("=", 1) for token in line.split() if "=" in token)
    values = tuple(int(fields[name]) for name in REPORT_FIELDS)
    require(fields.get("quiescent") == str(values == (0, 0, 0)).lower(),
            "reported quiescence differs from owner fields")
    return values


def await_line(events: queue.Queue[tuple[str, str]], stream_name: str, prefix: str,
               timeout: float = 5.0) -> str:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            name, line = events.get(timeout=max(0.01, deadline - time.monotonic()))
        except queue.Empty:
            break
        if name == stream_name and line.startswith(prefix):
            return line
    raise ValueError(f"daemon did not emit {prefix!r}")


class Daemon:
    def __init__(self, binary: Path, profile_pattern: Path, config_path: Path):
        environment = dict(os.environ, LLVM_PROFILE_FILE=str(profile_pattern))
        self.process = subprocess.Popen(
            [str(binary), "--admin-listen", "127.0.0.1:0", "--dns-listen", "127.0.0.1:0",
             "--resource-report", "--resolver-config", str(config_path)],
            cwd=ROOT, env=environment, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1,
        )
        self.events: queue.Queue[tuple[str, str]] = queue.Queue()
        assert self.process.stdout is not None and self.process.stderr is not None
        for name, stream in (("stdout", self.process.stdout), ("stderr", self.process.stderr)):
            threading.Thread(
                target=lambda tag=name, source=stream: [
                    self.events.put((tag, line.rstrip("\n"))) for line in source
                ], daemon=True,
            ).start()
        ready = await_line(self.events, "stdout", "DNS listening on ")
        self.address = ready.removeprefix("DNS listening on ").strip()
        host, port = self.address.rsplit(":", 1)
        self.dns_address = host, int(port)

    def sample(self, expected: tuple[int, int, int] | None = None,
               timeout: float = 3.0) -> tuple[str, tuple[int, int, int]]:
        self.process.send_signal(signal.SIGUSR1)
        line = await_line(self.events, "stderr", "native_socket_ownership version=1 ", timeout)
        state = parse_resource(line)
        if expected is not None:
            require(state == expected, f"owner sample {state} differs from expected {expected}")
        return line, state

    def stop(self) -> None:
        if self.process.poll() is None:
            self.process.send_signal(signal.SIGTERM)
        try:
            code = self.process.wait(timeout=8)
        except subprocess.TimeoutExpired as error:
            self.process.kill()
            self.process.wait()
            raise ValueError("instrumented tdnsd did not stop") from error
        require(code == 0, f"instrumented tdnsd exited with status {code}")


def write_config(path: Path, upstream: tuple[str, int]) -> None:
    config = {
        "views": [{"clients": "127.0.0.1/32", "default": {
            "mode": "udp", "address": f"{upstream[0]}:{upstream[1]}", "validate": False,
        }}],
        "limits": {"workers": 4, "queue": 16, "waiters": 16, "entries": 4,
                    "cache_bytes": 8192, "client_ms": 6000, "worker_ms": 6000},
    }
    path.write_text(json.dumps(config, separators=(",", ":")) + "\n")


def profile_for(profile_dir: Path, label: str) -> Path:
    files = sorted(profile_dir.glob(f"{label}-*.profraw"))
    require(len(files) == 1, f"{label}: expected one daemon profile, found {len(files)}")
    return files[0]


def capture_case(case: str, binary: Path, profile_dir: Path, scratch: Path) -> dict:
    profile_pattern = profile_dir / f"{case}-%p-%m.profraw"
    for stale_profile in profile_dir.glob(f"{case}-*.profraw"):
        stale_profile.unlink()
    peer_udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    peer_udp.bind(("127.0.0.1", 0))
    peer_udp.settimeout(4)
    peer_tcp = None
    held_stream = None
    dummy_stream = None
    client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    client.bind(("127.0.0.1", 0))
    client.settimeout(2)

    if case in ("tcp_stream", "tcp_connecting", "shutdown_tcp_connecting"):
        peer_tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        peer_tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        peer_tcp.bind(peer_udp.getsockname())
        peer_tcp.listen(0 if case in ("tcp_connecting", "shutdown_tcp_connecting") else 8)
        peer_tcp.settimeout(0.2)

    config_path = scratch / f"{case}.json"
    write_config(config_path, peer_udp.getsockname())
    daemon = Daemon(binary, profile_pattern, config_path)
    query = wire_query(0x4600 + tuple(CASE_FIELDS).index(case), case.encode("ascii"))
    sample_line = None
    sample_state = None
    peer_address = None
    upstream_query = None
    try:
        if case == "zero":
            sample_line, sample_state = daemon.sample(CASE_FIELDS[case])
        else:
            if case in ("tcp_connecting", "shutdown_tcp_connecting"):
                # A non-daemon connection fills listen(0)'s accept queue. The
                # daemon's following TCP retry remains in SYN-SENT, allowing
                # tcp_connecting to be sampled while the other owner counts
                # stay zero.
                dummy_stream = socket.create_connection(peer_tcp.getsockname(), timeout=2)
                dummy_stream.settimeout(1)
            client.sendto(query, daemon.dns_address)
            upstream_query, peer_address = peer_udp.recvfrom(4096)
            require(same_question(upstream_query, query),
                    f"{case}: daemon question differs from frozen input: "
                    f"expected={query.hex()} observed={upstream_query.hex()}")
            if case in ("tcp_stream", "tcp_connecting", "shutdown_tcp_connecting"):
                peer_udp.sendto(truncated_reply(upstream_query), peer_address)
            elif case != "udp_owner":
                peer_udp.sendto(refusal_reply(upstream_query), peer_address)
            if case == "tcp_stream":
                held_stream, _ = peer_tcp.accept()
                held_stream.settimeout(1)
                length = struct.unpack("!H", held_stream.recv(2))[0]
                framed = b""
                while len(framed) < length:
                    part = held_stream.recv(length - len(framed))
                    require(part, "TCP stream closed before query was observed")
                    framed += part
                require(same_question(framed, query), "TCP fallback question differs from frozen input")
            if case in ("tcp_connecting", "shutdown_tcp_connecting"):
                deadline = time.monotonic() + 2
                while True:
                    daemon.process.send_signal(signal.SIGUSR1)
                    sample_line = await_line(
                        daemon.events, "stderr", "native_socket_ownership version=1 ", 1,
                    )
                    sample_state = parse_resource(sample_line)
                    if sample_state == CASE_FIELDS[case]:
                        break
                    require(time.monotonic() < deadline,
                            f"TCP retry did not remain connecting; last state={sample_state}")
                    time.sleep(0.02)
            else:
                sample_line, sample_state = daemon.sample(CASE_FIELDS[case])

        require(sample_state == CASE_FIELDS[case], f"{case}: owner state was not observed")
        # Preserve the measured owner state in the report, then let the
        # operation finish so the runtime writes its instrumented profile.
        if case == "udp_owner":
            assert upstream_query is not None and peer_address is not None
            peer_udp.sendto(refusal_reply(upstream_query), peer_address)
            client.recvfrom(4096)
        if case != "shutdown_tcp_connecting":
            if held_stream is not None:
                held_stream.close()
                held_stream = None
            if dummy_stream is not None:
                dummy_stream.close()
                dummy_stream = None
            if peer_tcp is not None:
                peer_tcp.close()
                peer_tcp = None
        daemon.stop()
        shutdown_state = None
        if case == "shutdown_tcp_connecting":
            shutdown_line = await_line(
                daemon.events, "stderr", "native_socket_ownership version=1 ", 2,
            )
            shutdown_state = parse_resource(shutdown_line)
            require(shutdown_state == (0, 0, 0),
                    f"{case}: final shutdown report did not reach zero owners: {shutdown_state}")
        profile_path = profile_for(profile_dir, case)
        record = {
            "case_id": f"S01-RESOURCE-001-Q046-QUIESCENCE-{case.upper()}",
            "owner_state": dict(zip(REPORT_FIELDS, sample_state, strict=True)),
            "sample": sample_line,
            "profile": profile_path.relative_to(profile_dir).as_posix(),
            "profile_sha256": sha(profile_path),
        }
        if shutdown_state is not None:
            record["shutdown_state"] = dict(zip(REPORT_FIELDS, shutdown_state, strict=True))
            record["shutdown_sample"] = shutdown_line
        return record
    finally:
        if held_stream is not None:
            held_stream.close()
        if dummy_stream is not None:
            dummy_stream.close()
        if peer_tcp is not None:
            peer_tcp.close()
        if daemon.process.poll() is None:
            daemon.stop()
        client.close()
        peer_udp.close()


def export_profile(binary: Path, llvm: Path, profile: Path, work: Path,
                   build_source_root: Path = ROOT) -> dict:
    work.mkdir(parents=True, exist_ok=True)
    merged = work / f"{profile.stem}.profdata"
    subprocess.run([str(llvm / "llvm-profdata"), "merge", "-sparse", str(profile), "-o", str(merged)],
                   cwd=ROOT, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    build_source_root = build_source_root.resolve()
    current_source_root = ROOT.resolve()
    path_equivalence = (
        [f"--path-equivalence={build_source_root},{current_source_root}"]
        if build_source_root != current_source_root else []
    )
    exported = subprocess.check_output(
        [str(llvm / "llvm-cov"), "export", str(binary), f"-instr-profile={merged}",
         *path_equivalence, str(ROOT / NATIVE_SOURCE), str(ROOT / DAEMON_SOURCE)],
        cwd=ROOT, text=True,
    )
    data = json.loads(exported)
    return {
        "data": data["data"],
        "export_sha256": stable_export_sha256(exported, ROOT, build_source_root),
    }


def stable_export_sha256(exported: str, root: Path = ROOT,
                         build_source_root: Path | None = None) -> str:
    """Fingerprint LLVM output independently of capture and replay worktree paths."""
    roots = {root.resolve()}
    if build_source_root is not None:
        roots.add(build_source_root.resolve())
    normalized = exported
    for path in sorted(roots, key=lambda value: len(str(value)), reverse=True):
        normalized = normalized.replace(str(path), "<ROOT>")
    return hashlib.sha256(normalized.encode()).hexdigest()


def mapped_quiescent(export: dict, build_source_root: Path = ROOT) -> dict:
    source_path = (build_source_root / NATIVE_SOURCE).resolve()
    line = next(number for number, text in enumerate((ROOT / NATIVE_SOURCE).read_text().splitlines(), 1)
                if text.strip() == "self.udp_sockets == 0 && self.tcp_streams == 0 && self.tcp_connecting == 0")
    matches = []
    for unit in export["data"]:
        for function in unit["functions"]:
            for branch in function["branches"]:
                filename = Path(function["filenames"][branch[6]]).resolve()
                if (filename == source_path and branch[0] == line
                        and "NativeSocketSnapshot" in function["name"] and "quiescent" in function["name"]):
                    matches.append((function, branch))
    require(len(matches) == 3, f"quiescent release mapping is missing or ambiguous: {len(matches)} branches")
    functions = {function["name"] for function, _ in matches}
    require(len(functions) == 1, "quiescent conditions map to multiple compiled function occurrences")
    function = matches[0][0]
    ordered = sorted((branch for _, branch in matches), key=lambda row: row[1])
    return {
        "source": NATIVE_SOURCE.as_posix(),
        "line": line,
        "compiled_occurrence": function["name"],
        "function_count": function["count"],
        "conditions": [
            {"column": branch[1], "true_count": branch[4], "false_count": branch[5],
             "kind": branch[8]}
            for branch in ordered
        ],
        "mcdc_records": len(function.get("mcdc_records", [])),
    }


def shutdown_spans() -> list[tuple[int, int]]:
    lines = (ROOT / DAEMON_SOURCE).read_text().splitlines()
    starts = [index for index, text in enumerate(lines)
              if text.strip() == "while {"]
    require(starts, "shutdown settling loop source location is missing")
    spans = []
    for loop_start in starts:
        ends = [index for index in range(loop_start + 1, len(lines))
                if "tokio::time::Instant::now() < until" in lines[index]]
        require(ends, "shutdown settling loop condition boundary is missing")
        spans.append((loop_start + 1, ends[0] + 1))
    return spans


def mapped_shutdown(export: dict, build_source_root: Path = ROOT) -> list[dict]:
    source_path = (build_source_root / DAEMON_SOURCE).resolve()
    spans = shutdown_spans()
    rows = []
    for unit in export["data"]:
        for function in unit["functions"]:
            for branch in function["branches"]:
                filename = Path(function["filenames"][branch[6]]).resolve()
                if filename == source_path and any(
                    start <= branch[0] <= end for start, end in spans
                ):
                    rows.append({"compiled_occurrence": function["name"], "line": branch[0],
                                 "column": branch[1], "true_count": branch[4], "false_count": branch[5]})
    require(rows, "shutdown compiled mapping is empty")
    return sorted(rows, key=lambda row: (row["compiled_occurrence"], row["line"], row["column"]))


def export_shutdown_profile(binary: Path, profile: Path, work: Path) -> dict:
    work.mkdir(parents=True, exist_ok=True)
    llvm = shutdown_llvm_tools()
    merged = work / f"{profile.stem}.profdata"
    subprocess.run([str(llvm / "llvm-profdata"), "merge", "-sparse", str(profile), "-o", str(merged)],
                   cwd=ROOT, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    exported = subprocess.check_output(
        [str(llvm / "llvm-cov"), "export", str(binary), f"-instr-profile={merged}",
         str(ROOT / DAEMON_SOURCE)], cwd=ROOT, text=True,
    )
    data = json.loads(exported)
    return {"data": data["data"], "export_sha256": hashlib.sha256(exported.encode()).hexdigest()}


def shutdown_probe_locations(shutdown: list[dict]) -> tuple[dict, dict, dict, dict]:
    lines = (ROOT / DAEMON_SOURCE).read_text().splitlines()
    locations = {(row["line"], row["column"]): row for row in shutdown}
    resource_pending = next(
        (number, text.find("!sample.quiescent()") + 1)
        for number, text in enumerate(lines, 1) if "!sample.quiescent()" in text
    )
    socket_pending = next(
        (number, text.find("!sample.upstream_sockets.quiescent()") + 1)
        for number, text in enumerate(lines, 1)
        if "!sample.upstream_sockets.quiescent()" in text
    )
    decision_line = next(
        (number, text) for number, text in enumerate(lines, 1)
        if "native_resources_pending || forwarder_pending" in text
    )
    forwarder_pending = (decision_line[0], decision_line[1].rfind("forwarder_pending") + 1)
    deadline = next(
        (number, text.find("tokio::time::Instant::now() < until") + 1)
        for number, text in enumerate(lines, 1)
        if "tokio::time::Instant::now() < until" in text
    )
    require(resource_pending in locations, "shutdown resource condition is unmapped")
    require(socket_pending in locations, "shutdown upstream-socket condition is unmapped")
    require(forwarder_pending in locations, "shutdown forwarder condition is unmapped")
    require(deadline in locations, "shutdown settling deadline is unmapped")
    return (locations[socket_pending], locations[resource_pending],
            locations[forwarder_pending], locations[deadline])


def build_shutdown(binary: Path, receipt_path: Path) -> dict:
    clean_runtime_source()
    commit = git("rev-parse", "HEAD")
    require(same_runtime_source(ROOT, commit, "HEAD"), "runtime source changed before shutdown build")
    target_setting = os.environ.get("CARGO_TARGET_DIR")
    require(target_setting, "shutdown build requires an explicit CARGO_TARGET_DIR")
    target_dir = Path(target_setting)
    if not target_dir.is_absolute():
        target_dir = ROOT / target_dir
    target_dir = target_dir.resolve()
    binary = binary.resolve()
    expected_binary = (target_dir / "release/tdnsd").resolve()
    require(binary == expected_binary,
            f"shutdown binary must be the Cargo artifact at {expected_binary}")
    environment = {key: os.environ[key] for key in BUILD_ENV_KEYS if key in os.environ}
    environment.update({"RUSTC_BOOTSTRAP": "1", "CARGO_TARGET_DIR": str(target_dir)})
    result = subprocess.run(
        list(SHUTDOWN_BUILD_COMMAND), cwd=ROOT, env=environment,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False,
    )
    require(result.returncode == 0,
            "Q046 shutdown Cargo build failed with status "
            f"{result.returncode}; stdout tail={result.stdout[-3000:]!r}; "
            f"stderr tail={result.stderr[-3000:]!r}")
    artifact_rows = []
    for line in result.stdout.splitlines():
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if (row.get("reason") == "compiler-artifact"
                and row.get("target", {}).get("name") == "tdnsd"
                and "bin" in row.get("target", {}).get("kind", [])):
            artifact_rows.append(row)
    require(len(artifact_rows) == 1, "Cargo did not report one tdnsd binary artifact")
    artifact = artifact_rows[0]
    filenames = artifact.get("filenames")
    require(type(filenames) is list and str(binary) in filenames,
            "Cargo artifact does not name the requested daemon binary")
    source_paths = (DAEMON_SOURCE.as_posix(), "Cargo.lock")
    receipt = {
        "schema": SHUTDOWN_BUILD_SCHEMA,
        "source_commit": commit,
        "source_snapshot": {"schema": 1, "objects": objects(ROOT, commit)},
        "runtime_tree": objects(ROOT, commit)["crates"],
        "source_sha256": {path: sha(ROOT / path) for path in source_paths},
        "collector_sha256": sha(Path(__file__).resolve()),
        "toolchain": subprocess.check_output(
            ["rustc", f"+{SHUTDOWN_TOOLCHAIN}", "-Vv"], cwd=ROOT, env=environment, text=True,
        ),
        "cargo_version": subprocess.check_output(
            ["cargo", f"+{SHUTDOWN_TOOLCHAIN}", "-V"], cwd=ROOT, env=environment, text=True,
        ).strip(),
        "compiler_environment": environment,
        "build_command": list(SHUTDOWN_BUILD_COMMAND),
        "artifact": {
            "package_id": artifact.get("package_id"),
            "target": artifact.get("target"),
            "profile": artifact.get("profile"),
            "filenames": [str(path) for path in filenames],
        },
        "binary_sha256": sha(binary),
        "cargo_stdout_sha256": hashlib.sha256(result.stdout.encode()).hexdigest(),
        "cargo_stderr_sha256": hashlib.sha256(result.stderr.encode()).hexdigest(),
    }
    receipt_path = receipt_path.resolve()
    receipt_path.parent.mkdir(parents=True, exist_ok=True)
    receipt_path.write_text(json.dumps(receipt, indent=2) + "\n")
    return receipt


def validate_shutdown_build_receipt(receipt: dict, binary: Path, commit: str) -> None:
    require(receipt.get("schema") == SHUTDOWN_BUILD_SCHEMA,
            "Q046 shutdown build receipt schema differs")
    require(receipt.get("source_commit") == commit,
            "Q046 shutdown build receipt source differs")
    require(receipt.get("source_snapshot") == {"schema": 1, "objects": objects(ROOT, commit)},
            "Q046 shutdown build receipt source snapshot differs")
    require(receipt.get("runtime_tree") == objects(ROOT, commit)["crates"],
            "Q046 shutdown build receipt runtime tree differs")
    source_hashes = receipt.get("source_sha256")
    require(type(source_hashes) is dict
            and set(source_hashes) == {DAEMON_SOURCE.as_posix(), "Cargo.lock"},
            "Q046 shutdown build receipt source paths differ")
    for path, digest in source_hashes.items():
        require(digest == sha(ROOT / path), f"Q046 shutdown build input differs: {path}")
    require(receipt.get("collector_sha256") == captured_collector_sha(commit),
            "Q046 shutdown build receipt collector differs")
    toolchain = receipt.get("toolchain")
    require(type(toolchain) is str and toolchain.startswith("rustc 1.99.1 ")
            and "LLVM version: 23.1.1" in toolchain,
            "Q046 shutdown build receipt toolchain differs")
    cargo_version = receipt.get("cargo_version")
    require(type(cargo_version) is str and cargo_version.startswith("cargo 1.99.1 "),
            "Q046 shutdown build receipt Cargo version differs")
    require(receipt.get("build_command") == list(SHUTDOWN_BUILD_COMMAND),
            "Q046 shutdown build receipt command differs")
    environment = receipt.get("compiler_environment")
    require(type(environment) is dict and environment.get("RUSTC_BOOTSTRAP") == "1"
            and type(environment.get("CARGO_TARGET_DIR")) is str
            and Path(environment["CARGO_TARGET_DIR"]).is_absolute()
            and set(environment) <= {*BUILD_ENV_KEYS, "RUSTC_BOOTSTRAP", "CARGO_TARGET_DIR"},
            "Q046 shutdown build receipt compiler environment differs")
    artifact = receipt.get("artifact")
    require(type(artifact) is dict and type(artifact.get("target")) is dict
            and artifact["target"].get("name") == "tdnsd"
            and type(artifact["target"].get("kind")) is list
            and "bin" in artifact["target"]["kind"],
            "Q046 shutdown build receipt artifact is not tdnsd")
    profile = artifact.get("profile")
    require(type(profile) is dict and profile.get("opt_level") == "3"
            and profile.get("test") is False,
            "Q046 shutdown build receipt is not an optimized release artifact")
    require(type(artifact.get("filenames")) is list
            and str(binary.resolve()) in artifact["filenames"],
            "Q046 shutdown build receipt artifact path differs")
    require(sha(binary.resolve()) == receipt.get("binary_sha256"),
            "Q046 shutdown build receipt binary digest differs")
    for field in ("cargo_stdout_sha256", "cargo_stderr_sha256"):
        require(type(receipt.get(field)) is str and re.fullmatch(r"[0-9a-f]{64}", receipt[field]),
                f"Q046 shutdown build receipt {field} is malformed")


def capture_shutdown(binary: Path, output: Path, profile_dir: Path,
                     build_receipt_path: Path) -> dict:
    clean_runtime_source()
    commit = git("rev-parse", "HEAD")
    require(re.fullmatch(r"[0-9a-f]{40}", commit) is not None, "capture source commit is malformed")
    require(same_runtime_source(ROOT, commit, "HEAD"), "runtime source changed before capture")
    require(binary.is_file(), f"instrumented daemon does not exist: {binary}")
    build_receipt_path = build_receipt_path.resolve()
    require(build_receipt_path.is_relative_to(ROOT),
            "Q046 shutdown build receipt must be inside the repository")
    build_receipt = json.loads(build_receipt_path.read_bytes())
    validate_shutdown_build_receipt(build_receipt, binary, commit)
    output.parent.mkdir(parents=True, exist_ok=True)
    profile_dir.mkdir(parents=True, exist_ok=True)
    scratch = profile_dir / "scratch"
    scratch.mkdir(exist_ok=True)
    case = capture_case("shutdown_tcp_connecting", binary, profile_dir, scratch)
    profile = profile_dir / case["profile"]
    exported = export_shutdown_profile(binary, profile, scratch)
    shutdown = mapped_shutdown(exported)
    socket_pending, resource_pending, forwarder_pending, deadline = shutdown_probe_locations(shutdown)
    require(resource_pending["true_count"] > 0 and resource_pending["false_count"] > 0,
            "shutdown probe did not observe both resolver-work outcomes")
    require(socket_pending["true_count"] > 0 and socket_pending["false_count"] > 0,
            "shutdown probe did not observe both upstream-socket outcomes")
    require(deadline["true_count"] > 0,
            "shutdown probe did not observe the live settling deadline")
    report = {
        "schema": SHUTDOWN_SCHEMA,
        "case": "S01-RESOURCE-001-Q046-SHUTDOWN-QUIESCENCE",
        "source_commit": commit,
        "source_snapshot": {"schema": 1, "objects": objects(ROOT, commit)},
        "runtime_tree": objects(ROOT, commit)["crates"],
        "configuration": (
            "Linux x86_64; default features; optimized tdnsd target; daemon-only condition instrumentation"
        ),
        "toolchain": subprocess.check_output(
            ["rustc", f"+{SHUTDOWN_TOOLCHAIN}", "-Vv"], cwd=ROOT, text=True,
        ),
        "compiler_environment": {"RUSTC_BOOTSTRAP": "1"},
        "flags": SHUTDOWN_FLAGS,
        "build_command": list(SHUTDOWN_BUILD_COMMAND),
        "binary_sha256": sha(binary),
        "collector_sha256": sha(Path(__file__).resolve()),
        "build_receipt": {
            "path": build_receipt_path.relative_to(ROOT).as_posix(),
            "sha256": sha(build_receipt_path),
        },
        "source_sha256": {
            DAEMON_SOURCE.as_posix(): sha(ROOT / DAEMON_SOURCE),
            "Cargo.lock": sha(ROOT / "Cargo.lock"),
        },
        "case_observation": case,
        "llvm_export_sha256": exported["export_sha256"],
        "shutdown": shutdown,
        "shutdown_probe": {
            "tcp_connecting_observed_before_signal": case["owner_state"] == dict(
                zip(REPORT_FIELDS, CASE_FIELDS["shutdown_tcp_connecting"], strict=True),
            ),
            "final_native_socket_state": case.get("shutdown_state"),
            "resource_pending_true_count": resource_pending["true_count"],
            "resource_pending_false_count": resource_pending["false_count"],
            "upstream_socket_pending_true_count": socket_pending["true_count"],
            "upstream_socket_pending_false_count": socket_pending["false_count"],
            "forwarder_pending_true_count": forwarder_pending["true_count"],
            "forwarder_pending_false_count": forwarder_pending["false_count"],
            "settling_deadline_true_count": deadline["true_count"],
            "settling_deadline_false_count": deadline["false_count"],
        },
        "limitations": [
            "This run maps the daemon use of NativeSocketSnapshot::quiescent; the method's internal conditions remain in their separate record.",
            "The map covers one Linux x86_64 default-feature optimized tdnsd occurrence only.",
            "The deadline false outcome and deadline expiry with a resource still active were not observed.",
            "Other platforms, feature configurations and daemon decisions remain outside this observation.",
            "LLVM emitted no accepted MC/DC evidence; independent review remains pending.",
        ],
        "review_status": "pending independent review",
        "coverage_status": "live shutdown branches observed; no accepted MC/DC pairs",
    }
    require(same_runtime_source(ROOT, commit, "HEAD"), "runtime source changed during capture")
    output.write_text(json.dumps(report, indent=2) + "\n")
    return report


def verify_shutdown(report_path: Path, binary: Path, profile_dir: Path) -> dict:
    report = json.loads(report_path.read_bytes())
    validate_shutdown_manifest(report, ROOT)
    require(report.get("schema") == SHUTDOWN_SCHEMA, "Q046 shutdown schema differs")
    commit = report.get("source_commit")
    require(type(commit) is str and re.fullmatch(r"[0-9a-f]{40}", commit) is not None,
            "Q046 shutdown source commit is malformed")
    require(captured_collector_sha(commit) == report.get("collector_sha256"),
            "Q046 shutdown collector differs from its capture commit")
    require(report.get("source_snapshot") == {"schema": 1, "objects": objects(ROOT, commit)},
            "Q046 shutdown source snapshot differs from its capture commit")
    require(report.get("runtime_tree") == report["source_snapshot"]["objects"]["crates"],
            "Q046 shutdown runtime tree differs from its capture commit")
    require(same_runtime_source(ROOT, commit, "HEAD"),
            "Q046 shutdown runtime source differs from capture")
    require(sha(binary.resolve()) == report.get("binary_sha256"),
            "Q046 shutdown instrumented daemon differs")
    receipt_ref = report.get("build_receipt")
    require(type(receipt_ref) is dict and type(receipt_ref.get("path")) is str,
            "Q046 shutdown build receipt reference is malformed")
    receipt_path = (ROOT / receipt_ref["path"]).resolve()
    require(receipt_path.is_relative_to(ROOT) and sha(receipt_path) == receipt_ref.get("sha256"),
            "Q046 shutdown build receipt is missing or changed")
    validate_shutdown_build_receipt(
        json.loads(receipt_path.read_bytes()), binary.resolve(), commit,
    )
    for relative, digest in report.get("source_sha256", {}).items():
        require(sha(ROOT / relative) == digest, f"Q046 shutdown source input differs: {relative}")
    case = report.get("case_observation")
    require(type(case) is dict
            and case.get("case_id") == "S01-RESOURCE-001-Q046-QUIESCENCE-SHUTDOWN_TCP_CONNECTING"
            and tuple(case.get("owner_state", {}).get(field) for field in REPORT_FIELDS)
            == CASE_FIELDS["shutdown_tcp_connecting"],
            "Q046 shutdown active-owner observation differs")
    final_state = case.get("shutdown_state")
    require(type(final_state) is dict
            and all(type(final_state.get(field)) is int for field in REPORT_FIELDS)
            and final_state == dict(zip(REPORT_FIELDS, (0, 0, 0), strict=True)),
            "Q046 shutdown final native-socket state differs")
    require(type(case.get("shutdown_sample")) is str
            and "quiescent=true" in case["shutdown_sample"],
            "Q046 shutdown final native-socket sample is malformed")
    profile_name = case.get("profile")
    require(type(profile_name) is str and Path(profile_name).name == profile_name,
            "Q046 shutdown raw profile path is malformed")
    profile = profile_dir / profile_name
    require(profile.is_relative_to(profile_dir.resolve()) and sha(profile) == case.get("profile_sha256"),
            "Q046 shutdown raw profile is missing or changed")
    exported = export_shutdown_profile(binary.resolve(), profile, profile_dir / "scratch")
    require(exported["export_sha256"] == report.get("llvm_export_sha256"),
            "Q046 shutdown LLVM export differs")
    shutdown = mapped_shutdown(exported)
    require(shutdown == report.get("shutdown"), "Q046 shutdown compiled occurrences differ")
    socket_pending, resource_pending, forwarder_pending, deadline = shutdown_probe_locations(shutdown)
    require(resource_pending["true_count"] > 0 and resource_pending["false_count"] > 0
            and socket_pending["true_count"] > 0 and socket_pending["false_count"] > 0
            and deadline["true_count"] > 0,
            "Q046 shutdown live branches were not replayed")
    require(report.get("review_status") == "pending independent review"
            and report.get("coverage_status") == "live shutdown branches observed; no accepted MC/DC pairs",
            "Q046 shutdown review or coverage status overstates evidence")
    return {
        "source_commit": commit,
        "compiled_occurrences": sorted({row["compiled_occurrence"] for row in shutdown}),
        "shutdown_sites": len(shutdown),
        "resource_pending_true_count": resource_pending["true_count"],
        "resource_pending_false_count": resource_pending["false_count"],
        "upstream_socket_pending_true_count": socket_pending["true_count"],
        "upstream_socket_pending_false_count": socket_pending["false_count"],
        "forwarder_pending_true_count": forwarder_pending["true_count"],
        "forwarder_pending_false_count": forwarder_pending["false_count"],
        "settling_deadline_true_count": deadline["true_count"],
        "settling_deadline_false_count": deadline["false_count"],
        "review_status": report["review_status"],
        "coverage_status": report["coverage_status"],
    }


def write_shutdown_replay(report_path: Path, output: Path, summary: dict) -> dict:
    report_path = report_path.resolve()
    output = output.resolve()
    require(report_path.is_relative_to(ROOT) and output.is_relative_to(ROOT),
            "Q046 shutdown replay paths must be inside the repository")
    report = json.loads(report_path.read_bytes())
    replay = {
        "schema": "technitiumdns-rs.q046-native-quiescence-shutdown-replay.v2",
        "source_commit": report["source_commit"],
        "report": report_path.relative_to(ROOT).as_posix(),
        "report_sha256": sha(report_path),
        "binary_sha256": report["binary_sha256"],
        "collector_sha256": report["collector_sha256"],
        "build_receipt_sha256": report["build_receipt"]["sha256"],
        "raw_profiles": {
            "shutdown_tcp_connecting": report["case_observation"]["profile_sha256"],
        },
        "llvm_exports": {
            "shutdown_tcp_connecting": report["llvm_export_sha256"],
        },
        "replay_result": {
            "status": "passed",
            "shutdown_sites": summary["shutdown_sites"],
            "resource_pending_true_count": summary["resource_pending_true_count"],
            "resource_pending_false_count": summary["resource_pending_false_count"],
            "upstream_socket_pending_true_count": summary["upstream_socket_pending_true_count"],
            "upstream_socket_pending_false_count": summary["upstream_socket_pending_false_count"],
            "settling_deadline_true_count": summary["settling_deadline_true_count"],
            "settling_deadline_false_count": summary["settling_deadline_false_count"],
            "independent_review": "pending",
        },
        "scope": (
            "matching optimized default-feature Linux x86_64 Rust 1.99.1 daemon-only "
            "condition-instrumented tdnsd binary, build receipt and ignored raw profile; "
            "the internal NativeSocketSnapshot conjunction remains outside this compiled map"
        ),
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(replay, indent=2) + "\n")
    return replay


def capture(binary: Path, output: Path, profile_dir: Path) -> dict:
    clean_runtime_source()
    commit = git("rev-parse", "HEAD")
    require(re.fullmatch(r"[0-9a-f]{40}", commit) is not None, "capture source commit is malformed")
    require(same_runtime_source(ROOT, commit, "HEAD"), "runtime source changed before capture")
    require(binary.is_file(), f"instrumented daemon does not exist: {binary}")
    output.parent.mkdir(parents=True, exist_ok=True)
    profile_dir.mkdir(parents=True, exist_ok=True)
    scratch = profile_dir / "scratch"
    scratch.mkdir(exist_ok=True)
    llvm = llvm_tools()
    toolchain = subprocess.check_output(["rustc", f"+{TOOLCHAIN}", "-Vv"], cwd=ROOT, text=True)
    cases = {}
    for name in CASE_FIELDS:
        cases[name] = capture_case(name, binary.resolve(), profile_dir, scratch)
    profiles = {}
    for name, row in cases.items():
        profile = profile_dir / row["profile"]
        exported = export_profile(binary.resolve(), llvm, profile, scratch)
        shutdown = mapped_shutdown(exported)
        profiles[name] = {
            "llvm_export_sha256": exported["export_sha256"],
            "quiescent": mapped_quiescent(exported),
            "shutdown": shutdown,
        }
    shutdown_sites = {
        (row["line"], row["column"]): row
        for row in profiles["shutdown_tcp_connecting"]["shutdown"]
    }
    shutdown_lines = (ROOT / DAEMON_SOURCE).read_text().splitlines()
    pending_location = next(
        (number, text.find("!sample.quiescent()") + 1)
        for number, text in enumerate(shutdown_lines, 1)
        if "!sample.quiescent()" in text
    )
    require(pending_location in shutdown_sites
            and shutdown_sites[pending_location]["true_count"] > 0,
            "shutdown profile did not evaluate the non-quiescent resource branch")
    deadline_rows = [row for row in shutdown_sites.values()
                     if shutdown_lines[row["line"] - 1]
                     .find("tokio::time::Instant::now() < until") == row["column"] - 1]
    require(len(deadline_rows) == 1 and deadline_rows[0]["true_count"] > 0,
            "shutdown profile did not evaluate the live settling deadline")
    report = {
        "schema": SCHEMA,
        "case": "S01-RESOURCE-001",
        "source_commit": commit,
        "source_snapshot": {"schema": 1, "objects": objects(ROOT, commit)},
        "runtime_tree": objects(ROOT, commit)["crates"],
        "configuration": CONFIGURATION,
        "toolchain": toolchain,
        "flags": FLAGS,
        "build_command": list(BUILD_COMMAND),
        "binary_sha256": sha(binary.resolve()),
        "collector_sha256": sha(Path(__file__).resolve()),
        "source_sha256": {
            NATIVE_SOURCE.as_posix(): sha(ROOT / NATIVE_SOURCE),
            DAEMON_SOURCE.as_posix(): sha(ROOT / DAEMON_SOURCE),
            "Cargo.lock": sha(ROOT / "Cargo.lock"),
        },
        "cases": cases,
        "profiles": profiles,
        "shutdown_probe": {
            "case": "shutdown_tcp_connecting",
            "owner_state_at_signal": dict(zip(
                REPORT_FIELDS, CASE_FIELDS["shutdown_tcp_connecting"], strict=True,
            )),
            "observed_live_resource_branch": True,
            "observed_live_deadline": True,
            "verdict": "compiled shutdown branches observed; independent review pending; no MC/DC credit",
        },
        "candidate_pairs": [
            {"condition": index, "baseline": "zero", "non_quiescent": owner,
             "owner_fields_held": [field for field in REPORT_FIELDS if field not in (
                 "udp_sockets" if owner == "udp_owner" else
                 "tcp_streams" if owner == "tcp_stream" else "tcp_connecting")],
             "verdict": "compiled branch outcomes observed; independent review pending; no MC/DC credit"}
            for index, owner in enumerate(("udp_owner", "tcp_stream", "tcp_connecting"), 1)
        ],
        "limitations": [
            "The capture maps one Linux x86_64 default-feature optimized tdnsd occurrence only.",
            "The shutdown predicate is mapped in the same release binary; its measured profiles do not establish complete S01/S03 coverage.",
            "LLVM emitted no MC/DC records. Candidate branch pairs earn no accepted structural-coverage credit.",
            "Other platforms, feature configurations, transports, listener ingress and unmeasured cache residency remain outside this observation.",
        ],
        "review_status": "pending independent review",
        "coverage_status": "candidate compiled branch mapping; no accepted MC/DC pairs",
    }
    require(same_runtime_source(ROOT, commit, "HEAD"), "runtime source changed during capture")
    output.write_text(json.dumps(report, indent=2) + "\n")
    return report


def verify(report_path: Path, binary: Path, profile_dir: Path) -> dict:
    report = json.loads(report_path.read_bytes())
    require(report.get("schema") == SCHEMA, "Q046 quiescence schema differs")
    commit = report["source_commit"]
    require(captured_collector_sha(commit) == report["collector_sha256"],
            "Q046 producer digest differs from its capture commit")
    require(report["source_snapshot"] == {"schema": 1, "objects": objects(ROOT, commit)},
            "source snapshot differs from capture commit")
    require(same_runtime_source(ROOT, commit, "HEAD"), "current runtime source differs from capture")
    require(sha(binary.resolve()) == report["binary_sha256"], "instrumented daemon binary differs")
    for relative, digest in report["source_sha256"].items():
        require(sha(ROOT / relative) == digest, f"source input differs: {relative}")
    for name, expected in CASE_FIELDS.items():
        row = report["cases"][name]
        require(tuple(row["owner_state"][field] for field in REPORT_FIELDS) == expected,
                f"{name}: captured owner fields differ")
        profile = profile_dir / row["profile"]
        require(profile.is_relative_to(profile_dir.resolve()) and sha(profile) == row["profile_sha256"],
                f"{name}: raw profile is missing or changed")
        exported = export_profile(binary.resolve(), llvm_tools(), profile, profile_dir / "scratch")
        require(exported["export_sha256"] == report["profiles"][name]["llvm_export_sha256"],
                f"{name}: LLVM export differs")
        require(mapped_quiescent(exported) == report["profiles"][name]["quiescent"],
                f"{name}: quiescent compiled occurrence differs")
        require(mapped_shutdown(exported) == report["profiles"][name]["shutdown"],
                f"{name}: shutdown compiled occurrences differ")
    return {"source_commit": commit, "binary_sha256": report["binary_sha256"],
            "compiled_occurrence": report["profiles"]["zero"]["quiescent"]["compiled_occurrence"],
            "cases": len(report["cases"]), "candidate_pairs": len(report["candidate_pairs"]),
            "mcdc_records": sum(row["quiescent"]["mcdc_records"] for row in report["profiles"].values()),
            "review_status": report["review_status"]}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--profile-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--replay", type=Path)
    parser.add_argument("--build-shutdown", action="store_true")
    parser.add_argument("--build-receipt", type=Path)
    parser.add_argument("--shutdown-capture", action="store_true")
    parser.add_argument("--shutdown-replay", type=Path)
    args = parser.parse_args()
    if args.build_shutdown:
        require(args.output is None and args.replay is None and not args.shutdown_capture
                and args.shutdown_replay is None and args.build_receipt is not None,
                "shutdown build requires --build-receipt and cannot be combined with capture or replay")
        receipt = build_shutdown(args.binary.resolve(), args.build_receipt.resolve())
        print(json.dumps({
            "build_receipt": str(args.build_receipt.resolve()),
            "binary_sha256": receipt["binary_sha256"],
            "source_commit": receipt["source_commit"],
        }, indent=2))
        return
    if args.shutdown_replay:
        require(args.output is not None and not args.shutdown_capture and args.replay is None
                and not args.build_shutdown and args.build_receipt is None,
                "shutdown replay requires --output for its manifest and cannot be combined with capture or build")
        summary = verify_shutdown(
            args.shutdown_replay.resolve(), args.binary.resolve(), args.profile_dir.resolve(),
        )
        replay = write_shutdown_replay(args.shutdown_replay.resolve(), args.output.resolve(), summary)
        print(json.dumps({
            "manifest": str(args.output.resolve()),
            "manifest_sha256": sha(args.output.resolve()),
            "replay_result": replay["replay_result"],
        }, indent=2))
        return
    if args.shutdown_capture:
        require(args.output is not None and args.replay is None
                and args.shutdown_replay is None and args.build_receipt is not None,
                "shutdown capture requires --output and --build-receipt and cannot use replay")
        report = capture_shutdown(
            args.binary.resolve(), args.output.resolve(), args.profile_dir.resolve(),
            args.build_receipt.resolve(),
        )
        print(json.dumps({
            "output": str(args.output.resolve()),
            "case_id": report["case_observation"]["case_id"],
            "shutdown_sites": len(report["shutdown"]),
            "upstream_socket_pending_true_count": report["shutdown_probe"]["upstream_socket_pending_true_count"],
            "upstream_socket_pending_false_count": report["shutdown_probe"]["upstream_socket_pending_false_count"],
            "settling_deadline_true_count": report["shutdown_probe"]["settling_deadline_true_count"],
        }, indent=2))
        return
    require(args.build_receipt is None,
            "--build-receipt is only valid for --build-shutdown or --shutdown-capture")
    if args.replay:
        require(args.output is None, "--output is only valid for capture")
        print(json.dumps(verify(args.replay.resolve(), args.binary.resolve(), args.profile_dir.resolve()), indent=2))
        return
    require(args.output is not None, "capture requires --output")
    report = capture(args.binary.resolve(), args.output.resolve(), args.profile_dir.resolve())
    print(json.dumps({"output": str(args.output.resolve()), "cases": len(report["cases"]),
                      "candidate_pairs": len(report["candidate_pairs"]),
                      "compiled_occurrence": report["profiles"]["zero"]["quiescent"]["compiled_occurrence"]}, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        print(f"Q046 native quiescence release capture: {error}", file=sys.stderr)
        raise SystemExit(1)
