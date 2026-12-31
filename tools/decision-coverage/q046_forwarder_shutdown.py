#!/usr/bin/env python3
"""Capture release shutdown paths for an idle and an active explicit forwarder."""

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
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/decision-coverage"))
import q046_native_quiescence_release as release  # noqa: E402

SCHEMA = "technitiumdns-rs.q046-forwarder-shutdown.v1"
REPLAY_SCHEMA = "technitiumdns-rs.q046-forwarder-shutdown-replay.v1"
CASE = "S01-RESOURCE-001-Q046-SHUTDOWN-FORWARDER"
FORWARDER_EXPRESSION = "forwarder_pending"
DEADLINE_EXPRESSION = "tokio::time::Instant::now() < until"


def sha(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def site(shutdown: list[dict], expression: str) -> dict:
    lines = (ROOT / release.DAEMON_SOURCE).read_text().splitlines()
    matches = []
    for number, line in enumerate(lines, 1):
        if expression == FORWARDER_EXPRESSION:
            if "upstream_sockets_pending || native_resources_pending || forwarder_pending" in line:
                matches.append((number, line.rfind(expression) + 1))
        elif expression in line:
            matches.append((number, line.find(expression) + 1))
    require(len(matches) == 1, f"shutdown expression is missing or ambiguous: {expression}")
    location = matches[0]
    found = [row for row in shutdown if (row["line"], row["column"]) == location]
    require(len(found) == 1, f"compiled shutdown site is missing or ambiguous: {expression}")
    return found[0]


def forwarder_config(path: Path, peer: tuple[str, int]) -> None:
    config = {
        "networkGroupMap": {"127.0.0.0/8": "main"},
        "forwarders": [{
            "name": "peer", "forwarderProtocol": "Udp",
            "forwarderAddresses": [f"{peer[0]}:{peer[1]}"],
            "dnssecValidation": False,
        }],
        "groups": [{"name": "main", "forwardings": [
            {"domains": ["*"], "forwarders": ["peer"]},
        ]}],
    }
    path.write_text(json.dumps(config, separators=(",", ":")) + "\n")


def run_case(name: str, binary: Path, work: Path, peer: socket.socket,
             *, hold_query: bool) -> dict:
    config = work / f"{name}.json"
    forwarder_config(config, peer.getsockname())
    profile_pattern = work / f"{name}-%p-%m.profraw"
    for stale_profile in work.glob(f"{name}-*.profraw"):
        stale_profile.unlink()
    log_queue: queue.Queue[tuple[str, str]] = queue.Queue()
    command = [str(binary), "--admin-listen", "127.0.0.1:0", "--dns-listen",
               "127.0.0.1:0", "--resource-report", "--forwarding-config", str(config)]
    started = time.monotonic()
    process = subprocess.Popen(
        command, cwd=ROOT, env=dict(os.environ, LLVM_PROFILE_FILE=str(profile_pattern)),
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, bufsize=1,
    )
    readers = []
    for label, stream in (("stdout", process.stdout), ("stderr", process.stderr)):
        assert stream is not None
        reader = threading.Thread(
            target=lambda tag=label, source=stream: [
                log_queue.put((tag, line.rstrip("\n"))) for line in source
            ], daemon=True,
        )
        reader.start()
        readers.append(reader)
    observed_query = None
    client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    client.bind(("127.0.0.1", 0))
    client.settimeout(1)
    try:
        ready = release.await_line(log_queue, "stdout", "DNS listening on ")
        host, port = ready.removeprefix("DNS listening on ").strip().rsplit(":", 1)
        if hold_query:
            query = release.wire_query(0x4646, b"forwarder-shutdown")
            client.sendto(query, (host, int(port)))
            observed_query, source = peer.recvfrom(4096)
            require(release.same_question(observed_query, query),
                    "held forwarder request differs from the synthetic query")
        if process.poll() is None:
            process.send_signal(signal.SIGTERM)
        try:
            code = process.wait(timeout=8)
        except subprocess.TimeoutExpired as error:
            process.kill()
            process.wait()
            raise ValueError(f"{name}: daemon did not stop") from error
        require(code == 0, f"{name}: daemon exited with status {code}")
    finally:
        client.close()
        if process.poll() is None:
            process.kill()
            process.wait()
    for reader in readers:
        reader.join(timeout=2)
        require(not reader.is_alive(), f"{name}: daemon output observer did not finish")
    lines = []
    while not log_queue.empty():
        label, line = log_queue.get_nowait()
        lines.append({"stream": label, "line": line})
    status = [entry["line"] for entry in lines
              if entry["line"].startswith("forwarder_resource_budget version=3 ")]
    expected_state = "active_in_use=1" if hold_query else "active_in_use=0"
    require(any(expected_state in line for line in status),
            f"{name}: forwarder monitor did not report {expected_state}")
    profile = release.profile_for(work, name)
    exported = release.export_shutdown_profile(binary, profile, work)
    shutdown = release.mapped_shutdown(exported)
    forwarder = site(shutdown, FORWARDER_EXPRESSION)
    deadline = site(shutdown, DEADLINE_EXPRESSION)
    if hold_query:
        require(forwarder["true_count"] > 0,
                "held request did not exercise the active forwarder condition")
        require(deadline["false_count"] > 0,
                "held forwarder did not keep work active through the settling deadline")
    else:
        require(forwarder["true_count"] == 0 and forwarder["false_count"] > 0,
                "idle forwarder did not exercise the quiescent condition")
    return {
        "case_id": f"{CASE}-{name.upper()}",
        "process_id": process.pid,
        "held_query": hold_query,
        "peer_request_count": 1 if observed_query is not None else 0,
        "peer_query_sha256": hashlib.sha256(observed_query).hexdigest()
        if observed_query is not None else None,
        "peer_request_withheld": hold_query,
        "config_sha256": sha(config),
        "profile": profile.name,
        "profile_sha256": sha(profile),
        "llvm_export_sha256": exported["export_sha256"],
        "shutdown": shutdown,
        "forwarder_status": status,
        "elapsed_ms": round((time.monotonic() - started) * 1000),
    }


def capture(binary: Path, profile_dir: Path, output: Path, build_receipt_path: Path,
            outer_namespace: str) -> dict:
    release.clean_runtime_source()
    commit = release.git("rev-parse", "HEAD")
    require(re.fullmatch(r"[0-9a-f]{40}", commit) is not None,
            "capture source commit is malformed")
    require(release.same_runtime_source(ROOT, commit, "HEAD"),
            "runtime source changed before capture")
    require(os.readlink("/proc/self/ns/net") != outer_namespace,
            "capture must use a fresh network namespace")
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    require(socket.if_nameindex() == [(1, "lo")],
            "capture namespace must contain only loopback")
    binary = binary.resolve()
    require(binary.is_file(), f"instrumented daemon is missing: {binary}")
    build_receipt_path = build_receipt_path.resolve()
    require(build_receipt_path.is_relative_to(ROOT),
            "build receipt must be inside the repository")
    receipt = json.loads(build_receipt_path.read_bytes())
    release.validate_shutdown_build_receipt(receipt, binary, commit)
    require(profile_dir.resolve().is_relative_to(ROOT),
            "raw profiles must stay under the ignored repository reference directory")
    require(not output.exists(), "capture refuses to replace an observation")
    profile_dir.mkdir(parents=True, exist_ok=True)
    peer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    peer.bind(("127.0.0.1", 0))
    peer.settimeout(4)
    try:
        idle = run_case("forwarder_idle", binary, profile_dir, peer, hold_query=False)
        held = run_case("forwarder_held", binary, profile_dir, peer, hold_query=True)
    finally:
        peer.close()
    a = site(idle["shutdown"], FORWARDER_EXPRESSION)
    b = site(held["shutdown"], FORWARDER_EXPRESSION)
    require(a["compiled_occurrence"] == b["compiled_occurrence"]
            and (a["line"], a["column"]) == (b["line"], b["column"])
            and a["false_count"] > 0 and b["true_count"] > 0,
            "forwarder condition observations do not share one compiled occurrence")
    report = {
        "schema": SCHEMA,
        "case": CASE,
        "source_commit": commit,
        "source_snapshot": {"schema": 1, "objects": release.objects(ROOT, commit)},
        "runtime_tree": release.objects(ROOT, commit)["crates"],
        "configuration": "Linux x86_64; default features; optimized tdnsd; explicit UDP forwarder",
        "toolchain": subprocess.check_output(
            ["rustc", f"+{release.SHUTDOWN_TOOLCHAIN}", "-Vv"], cwd=ROOT, text=True,
        ),
        "binary_sha256": sha(binary),
        "collector_sha256": sha(Path(__file__).resolve()),
        "build_receipt": {
            "path": build_receipt_path.relative_to(ROOT).as_posix(),
            "sha256": sha(build_receipt_path),
        },
        "source_sha256": {
            release.DAEMON_SOURCE.as_posix(): sha(ROOT / release.DAEMON_SOURCE),
            "Cargo.lock": sha(ROOT / "Cargo.lock"),
        },
        "outer_namespace": outer_namespace,
        "namespace": os.readlink("/proc/self/ns/net"),
        "observations": [idle, held],
        "candidate_pair": {
            "compiled_occurrence": a["compiled_occurrence"],
            "line": a["line"],
            "column": a["column"],
            "condition": FORWARDER_EXPRESSION,
            "false_case": idle["case_id"],
            "true_case": held["case_id"],
            "verdict": "candidate branch pair; independent review pending; no MC/DC credit",
        },
        "deadline": {
            "compiled_occurrence": site(held["shutdown"], DEADLINE_EXPRESSION)["compiled_occurrence"],
            "true_count": site(held["shutdown"], DEADLINE_EXPRESSION)["true_count"],
            "false_count": site(held["shutdown"], DEADLINE_EXPRESSION)["false_count"],
            "verdict": "both outcomes observed with held forwarder work; independent review pending",
        },
        "review_status": "pending independent review",
        "coverage_status": "supplemental forwarder and deadline branches observed; no accepted MC/DC credit",
    }
    require(release.same_runtime_source(ROOT, commit, "HEAD"),
            "runtime source changed during capture")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2) + "\n")
    return report


def validate_report(report: object, root: Path = ROOT) -> dict:
    """Check committed provenance and branch observations without raw profiles."""
    require(type(report) is dict and report.get("schema") == SCHEMA and report.get("case") == CASE,
            "forwarder shutdown report identity differs")
    commit = report.get("source_commit")
    require(type(commit) is str and re.fullmatch(r"[0-9a-f]{40}", commit) is not None,
            "forwarder shutdown source commit is malformed")
    require(release.same_runtime_source(root, commit, "HEAD"),
            "forwarder shutdown runtime source is stale")
    require(report.get("source_snapshot") == {"schema": 1, "objects": release.objects(root, commit)},
            "forwarder shutdown source snapshot differs")
    require(report.get("runtime_tree") == release.objects(root, commit)["crates"],
            "forwarder shutdown runtime tree differs")
    require(report.get("configuration") ==
            "Linux x86_64; default features; optimized tdnsd; explicit UDP forwarder",
            "forwarder shutdown configuration differs")
    toolchain = report.get("toolchain")
    require(type(toolchain) is str and toolchain.startswith("rustc 1.99.1 ")
            and "LLVM version: 23.1.1" in toolchain,
            "forwarder shutdown toolchain differs")
    for field in ("binary_sha256", "collector_sha256"):
        require(type(report.get(field)) is str and re.fullmatch(r"[0-9a-f]{64}", report[field]),
                f"forwarder shutdown {field} is malformed")
    collector = "tools/decision-coverage/q046_forwarder_shutdown.py"
    recorded_collector = subprocess.check_output(
        ["git", "show", f"{commit}:{collector}"], cwd=root, stderr=subprocess.PIPE,
    )
    require(hashlib.sha256(recorded_collector).hexdigest() == report["collector_sha256"],
            "forwarder shutdown collector differs from its capture commit")
    source_hashes = report.get("source_sha256")
    expected_source_hashes = {
        release.DAEMON_SOURCE.as_posix(): hashlib.sha256(
            subprocess.check_output(["git", "show", f"{commit}:{release.DAEMON_SOURCE.as_posix()}"], cwd=root)
        ).hexdigest(),
        "Cargo.lock": hashlib.sha256(subprocess.check_output(
            ["git", "show", f"{commit}:Cargo.lock"], cwd=root,
        )).hexdigest(),
    }
    require(source_hashes == expected_source_hashes,
            "forwarder shutdown source-file digests differ")
    receipt = report.get("build_receipt")
    require(type(receipt) is dict and set(receipt) == {"path", "sha256"}
            and type(receipt.get("path")) is str
            and receipt["path"].startswith(".reference/")
            and type(receipt.get("sha256")) is str
            and re.fullmatch(r"[0-9a-f]{64}", receipt["sha256"]),
            "forwarder shutdown build receipt reference is malformed")
    namespace = report.get("namespace")
    outer_namespace = report.get("outer_namespace")
    require(type(namespace) is str and type(outer_namespace) is str
            and namespace.startswith("net:[") and namespace.endswith("]")
            and outer_namespace.startswith("net:[") and outer_namespace.endswith("]")
            and namespace != outer_namespace,
            "forwarder shutdown namespace isolation is not recorded")
    observations = report.get("observations")
    require(type(observations) is list and len(observations) == 2,
            "forwarder shutdown observation count differs")
    idle, held = observations
    require(idle.get("case_id") == f"{CASE}-FORWARDER_IDLE"
            and held.get("case_id") == f"{CASE}-FORWARDER_HELD"
            and idle.get("process_id") != held.get("process_id"),
            "forwarder shutdown processes or case IDs differ")
    require(idle.get("held_query") is False and idle.get("peer_request_count") == 0
            and held.get("held_query") is True and held.get("peer_request_count") == 1
            and held.get("peer_request_withheld") is True,
            "forwarder shutdown peer observations differ")
    for item in observations:
        require(item.get("config_sha256") == idle.get("config_sha256"),
                "forwarder shutdown configuration changed between cases")
        for field in ("config_sha256", "profile_sha256", "llvm_export_sha256"):
            require(type(item.get(field)) is str and re.fullmatch(r"[0-9a-f]{64}", item[field]),
                    f"forwarder shutdown {field} is malformed")
        profile = item.get("profile")
        require(type(profile) is str and Path(profile).name == profile
                and profile.startswith("forwarder_") and profile.endswith(".profraw"),
                "forwarder shutdown profile path is malformed")
        rows = item.get("shutdown")
        expected_sites = release.shutdown_spans()
        require(type(rows) is list and len(rows) == 5,
                "forwarder shutdown compiled-site count differs")
        locations = set()
        for row in rows:
            require(type(row) is dict and type(row.get("compiled_occurrence")) is str
                    and row["compiled_occurrence"], "forwarder shutdown compiled site is malformed")
            location = (row.get("line"), row.get("column"))
            require(type(location[0]) is int and type(location[1]) is int and location not in locations,
                    "forwarder shutdown compiled site location is malformed or duplicated")
            require(any(start <= location[0] <= end for start, end in expected_sites),
                    "forwarder shutdown compiled site lies outside the source loop")
            require(type(row.get("true_count")) is int and row["true_count"] >= 0
                    and type(row.get("false_count")) is int and row["false_count"] >= 0,
                    "forwarder shutdown compiled counts are malformed")
            locations.add(location)
        target = site(rows, FORWARDER_EXPRESSION)
        if item is held:
            require(target["true_count"] > 0,
                    "held forwarder did not exercise the active monitor condition")
        else:
            require(target["true_count"] == 0 and target["false_count"] > 0,
                    "idle forwarder did not exercise the quiescent monitor condition")
    idle_site = site(idle["shutdown"], FORWARDER_EXPRESSION)
    held_site = site(held["shutdown"], FORWARDER_EXPRESSION)
    deadline = site(held["shutdown"], DEADLINE_EXPRESSION)
    pair = report.get("candidate_pair")
    require(pair == {
        "compiled_occurrence": idle_site["compiled_occurrence"],
        "line": idle_site["line"],
        "column": idle_site["column"],
        "condition": FORWARDER_EXPRESSION,
        "false_case": idle["case_id"],
        "true_case": held["case_id"],
        "verdict": "candidate branch pair; independent review pending; no MC/DC credit",
    } and idle_site["compiled_occurrence"] == held_site["compiled_occurrence"],
            "forwarder shutdown candidate pair differs")
    require(report.get("deadline") == {
        "compiled_occurrence": deadline["compiled_occurrence"],
        "true_count": deadline["true_count"],
        "false_count": deadline["false_count"],
        "verdict": "both outcomes observed with held forwarder work; independent review pending",
    } and deadline["true_count"] > 0 and deadline["false_count"] > 0,
            "forwarder shutdown deadline outcomes differ")
    require(report.get("review_status") == "pending independent review"
            and report.get("coverage_status") ==
            "supplemental forwarder and deadline branches observed; no accepted MC/DC credit",
            "forwarder shutdown coverage status overstates evidence")
    return {
        "source_commit": commit,
        "observations": 2,
        "forwarder_false_count": idle_site["false_count"],
        "forwarder_true_count": held_site["true_count"],
        "deadline_true_count": deadline["true_count"],
        "deadline_false_count": deadline["false_count"],
        "independent_review": "pending",
        "mcdc_credit": "none",
    }


def validate_replay_manifest(manifest: object, report: dict, report_path: Path,
                             root: Path = ROOT) -> dict:
    require(type(manifest) is dict, "forwarder shutdown replay manifest is malformed")
    summary = validate_report(report, root)
    expected = {
        "schema": REPLAY_SCHEMA,
        "report": report_path.relative_to(root).as_posix(),
        "report_sha256": sha(report_path),
        "binary_sha256": report["binary_sha256"],
        "result": {"status": "passed", **summary},
    }
    require(manifest == expected, "forwarder shutdown replay manifest differs")
    return summary


def replay(report_path: Path, binary: Path, profile_dir: Path) -> dict:
    report = json.loads(report_path.read_bytes())
    profile_dir = profile_dir.resolve()
    validate_report(report)
    commit = report.get("source_commit")
    require(type(commit) is str and release.same_runtime_source(ROOT, commit, "HEAD"),
            "forwarder shutdown runtime source is stale")
    require(report.get("source_snapshot") == {"schema": 1, "objects": release.objects(ROOT, commit)},
            "forwarder shutdown source snapshot differs")
    require(sha(binary.resolve()) == report.get("binary_sha256"),
            "forwarder shutdown binary differs")
    require(sha(Path(__file__).resolve()) == report.get("collector_sha256"),
            "forwarder shutdown collector differs")
    receipt_ref = report.get("build_receipt")
    require(type(receipt_ref) is dict, "forwarder shutdown build receipt is missing")
    receipt_path = (ROOT / receipt_ref["path"]).resolve()
    require(receipt_path.is_relative_to(ROOT) and sha(receipt_path) == receipt_ref["sha256"],
            "forwarder shutdown build receipt differs")
    release.validate_shutdown_build_receipt(json.loads(receipt_path.read_bytes()), binary.resolve(), commit)
    require(report.get("source_sha256") == {
        release.DAEMON_SOURCE.as_posix(): sha(ROOT / release.DAEMON_SOURCE),
        "Cargo.lock": sha(ROOT / "Cargo.lock"),
    }, "forwarder shutdown source files differ")
    observations = report.get("observations")
    require(type(observations) is list and len(observations) == 2,
            "forwarder shutdown observation count differs")
    with tempfile.TemporaryDirectory(prefix="tdns-q046-forwarder-replay-") as temporary:
        scratch = Path(temporary)
        for item in observations:
            profile_name = item.get("profile")
            require(type(profile_name) is str and Path(profile_name).name == profile_name,
                    "forwarder shutdown profile path is malformed")
            profile = profile_dir / profile_name
            require(profile.is_relative_to(profile_dir) and sha(profile) == item["profile_sha256"],
                    "forwarder shutdown raw profile differs")
            exported = release.export_shutdown_profile(binary.resolve(), profile, scratch)
            require(exported["export_sha256"] == item["llvm_export_sha256"],
                    "forwarder shutdown LLVM export differs")
            require(release.mapped_shutdown(exported) == item["shutdown"],
                    "forwarder shutdown compiled map differs")
    idle, held = observations
    idle_site = site(idle["shutdown"], FORWARDER_EXPRESSION)
    held_site = site(held["shutdown"], FORWARDER_EXPRESSION)
    deadline = site(held["shutdown"], DEADLINE_EXPRESSION)
    require(idle_site["false_count"] > 0 and held_site["true_count"] > 0
            and deadline["true_count"] > 0 and deadline["false_count"] > 0,
            "forwarder shutdown condition outcomes are incomplete")
    require(report.get("review_status") == "pending independent review",
            "forwarder shutdown review status overstates the evidence")
    return {
        "source_commit": commit,
        "observations": len(observations),
        "forwarder_false_count": idle_site["false_count"],
        "forwarder_true_count": held_site["true_count"],
        "deadline_true_count": deadline["true_count"],
        "deadline_false_count": deadline["false_count"],
        "independent_review": "pending",
        "mcdc_credit": "none",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--profile-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--build-receipt", type=Path)
    parser.add_argument("--outer-namespace")
    parser.add_argument("--replay", type=Path)
    args = parser.parse_args()
    if args.replay is not None:
        require(args.build_receipt is None and args.outer_namespace is None,
                "replay cannot include capture-only arguments")
        require(not args.output.exists(), "replay refuses to replace a manifest")
        summary = replay(args.replay, args.binary, args.profile_dir)
        manifest = {
            "schema": REPLAY_SCHEMA,
            "report": args.replay.resolve().relative_to(ROOT).as_posix(),
            "report_sha256": sha(args.replay.resolve()),
            "binary_sha256": sha(args.binary.resolve()),
            "result": {"status": "passed", **summary},
        }
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(manifest, indent=2) + "\n")
        print(json.dumps(manifest, indent=2))
        return
    require(args.build_receipt is not None and args.outer_namespace,
            "capture requires --build-receipt and --outer-namespace")
    print(json.dumps(capture(args.binary, args.profile_dir, args.output,
                             args.build_receipt, args.outer_namespace), indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        print(f"Q046 forwarder shutdown capture: {error}", file=sys.stderr)
        raise SystemExit(1)
