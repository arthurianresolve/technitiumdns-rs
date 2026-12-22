#!/usr/bin/env python3
"""Summarize the existing DoT diagnostic JSONL without changing its workload."""

import argparse
import hashlib
import json
import math
import re
import statistics
import sys
import tempfile
from pathlib import Path


def integer(value, minimum, label):
    if type(value) is not int or value < minimum:
        raise ValueError(f"{label} must be an integer >= {minimum}")
    return value


def latency_summary(values):
    ordered = sorted(values)
    return {
        "samples": len(ordered),
        "min_us": ordered[0],
        "p50_us": statistics.median(ordered),
        "p95_us": ordered[math.ceil(len(ordered) * 0.95) - 1],
        "p99_us": ordered[math.ceil(len(ordered) * 0.99) - 1],
        "max_us": ordered[-1],
    }


LEGACY_HARNESS = "2bf7b650f9e4323f45789fe30ace79294c3c33cd180e9fcc4b27fd2e87e716d8"


def unique_fields(pairs):
    row = {}
    for key, value in pairs:
        if key in row:
            raise ValueError(f"duplicate JSON field: {key}")
        row[key] = value
    return row


def nonfinite(value):
    raise ValueError(f"non-finite JSON value: {value}")


def summarize(data):
    rows = [json.loads(line, object_pairs_hook=unique_fields, parse_constant=nonfinite) for line in data.splitlines() if line.strip()]
    if not rows or any(not isinstance(row, dict) for row in rows):
        raise ValueError("expected a provenance object followed by trial objects")
    provenance, *trials = rows
    if provenance.get("kind") != "provenance":
        raise ValueError("first row must be provenance")
    if provenance.get("path") != "selected DoT forwarding":
        raise ValueError("unsupported diagnostic path")
    if provenance.get("status") != "diagnostic, not S15 release acceptance":
        raise ValueError("expected diagnostic status")
    if type(provenance.get("dirty")) is not bool:
        raise ValueError("missing source dirty state")
    for field, length in (("commit", 40), ("binary_sha256", 64),
                          ("harness_sha256", 64), ("lock_sha256", 64)):
        value = provenance.get(field)
        if not isinstance(value, str) or not re.fullmatch(f"[0-9a-f]{{{length}}}", value):
            raise ValueError(f"invalid provenance {field}")
    for field in ("host", "python", "openssl"):
        if not isinstance(provenance.get(field), str) or not provenance[field].strip():
            raise ValueError(f"missing provenance {field}")
    legacy = "profile_version" not in provenance and provenance["harness_sha256"] == LEGACY_HARNESS
    if not legacy and integer(provenance.get("profile_version"), 2, "profile_version") != 2:
        raise ValueError("unsupported profile version")
    runs = integer(provenance.get("runs"), 1, "runs")
    questions = integer(provenance.get("questions"), 1, "questions")
    if questions > 1000:
        raise ValueError("questions exceeds the producer's 1000-question limit")
    if len(trials) != runs:
        raise ValueError(f"incomplete profile: expected {runs} trials, found {len(trials)}")

    samples = {"cold": [], "warm": []}
    per_run = []
    for index, trial in enumerate(trials, 1):
        if trial.get("kind") != "trial" or integer(trial.get("run"), 1, "run") != index:
            raise ValueError("trials must be numbered once each in order")
        metrics = {}
        for phase in samples:
            values = trial.get(f"{phase}_us")
            if not isinstance(values, list) or len(values) != questions:
                raise ValueError(f"run {index}: wrong {phase} sample count")
            for value in values:
                integer(value, 0, f"run {index} {phase} latency")
            metrics[phase] = latency_summary(values)
            for quantile in ("p50", "p95"):
                field = f"{phase}_{quantile}_us"
                recorded = trial.get(field)
                if type(recorded) not in (int, float) or recorded != metrics[phase][f"{quantile}_us"]:
                    raise ValueError(f"run {index}: {field} disagrees with raw samples")
            samples[phase].extend(values)
        cold = integer(trial.get("tls_handshakes_after_cold"), 1, "cold handshakes")
        warm = integer(trial.get("tls_handshakes_after_warm"), 1, "warm handshakes")
        upstream = integer(trial.get("upstream_queries"), 1, "upstream queries")
        if cold > questions + 1 or warm != cold or upstream != questions + 1:
            raise ValueError(f"run {index}: unexpected peer work or warm connection activity")
        if not legacy:
            if (integer(trial.get("upstream_after_warmup"), 0, "warm-up peer count") != 1
                    or integer(trial.get("upstream_after_cold"), 0, "cold peer count") != upstream):
                raise ValueError(f"run {index}: unexpected phase-specific upstream work")
        per_run.append({"run": index, **metrics, "tls_handshakes": cold,
                        "upstream_queries": upstream})

    return {
        "schema": 2,
        "phase_peer_work_observed": not legacy,
        "status": "diagnostic",
        "case_ids": ["S05-DOT-REUSE", "S05-FORWARD-002"],
        "input_sha256": hashlib.sha256(data).hexdigest(),
        "reporter_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "provenance": provenance,
        "scenarios": {phase: latency_summary(values) for phase, values in samples.items()},
        "per_run": per_run,
        "trials": trials,
        "limitations": [
            *(["Legacy profile measured upstream requests across the entire run only."] if legacy else []),
            "Descriptive pooled samples; no confidence interval, speedup or release verdict.",
            "Source is dirty; comparison is unverified." if provenance["dirty"] else
            "Source was recorded clean; binary/source association requires the build log.",
            "Producer exit status requires the run log; record completeness is checked here.",
            "The sequential DoT profile measures latency and peer work only.",
            "Toolchain, build flags, CPU/power policy and background load need a separate run record.",
            "No Technitium reference comparison or S15/Q042 acceptance is established.",
        ],
    }


def markdown(report):
    provenance = report["provenance"]

    def literal(value):
        return str(value).replace("`", "'").replace("|", "\\|").replace("\n", " ")

    lines = [
        "# DoT forwarding diagnostic",
        "",
        "Cases: `S05-DOT-REUSE`, `S05-FORWARD-002`. Status: **diagnostic**.",
        "",
        f"Source: `{provenance['commit']}`; dirty: `{str(provenance['dirty']).lower()}`.",
        f"Host: `{literal(provenance['host'])}`; Python: `{literal(provenance['python'])}`; "
        f"TLS peer: `{literal(provenance['openssl'])}`.",
        f"Binary SHA-256: `{provenance['binary_sha256']}`.",
        f"Harness SHA-256: `{provenance['harness_sha256']}`.",
        f"Lockfile SHA-256: `{provenance['lock_sha256']}`.",
        f"Input SHA-256: `{report['input_sha256']}`.",
        f"Reporter SHA-256: `{report['reporter_sha256']}`.",
        "",
        f"{provenance['runs']} fresh-daemon runs, each with one discarded warm-up, "
        f"{provenance['questions']} distinct cold questions and the same questions warm. "
        "Latency percentiles below pool the raw samples across runs; p95/p99 use nearest rank.",
        "",
        "| Scenario | Samples | p50 (µs) | p95 (µs) | p99 (µs) | Min (µs) | Max (µs) |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    names = ("DoT cache miss", "Cached answer") if report["phase_peer_work_observed"] else (
        "Distinct question", "Warm repeat")
    for phase, name in zip(("cold", "warm"), names):
        row = report["scenarios"][phase]
        lines.append(f"| {name} | {row['samples']} | {row['p50_us']:g} | {row['p95_us']:g} | "
                     f"{row['p99_us']:g} | {row['min_us']:g} | {row['max_us']:g} |")
    lines += ["", "| Run | Cold p95 (µs) | Warm p95 (µs) | TLS handshakes | Upstream queries |",
              "| --- | ---: | ---: | ---: | ---: |"]
    for row in report["per_run"]:
        lines.append(f"| {row['run']} | {row['cold']['p95_us']:g} | {row['warm']['p95_us']:g} | "
                     f"{row['tls_handshakes']} | {row['upstream_queries']} |")
    lines += ["", "The producer checks response source, ID, question, RCODE, answer address, "
              "TTL and peer work. This reporter checks the complete declared run, raw-sample "
              "summaries and peer-count consistency; it does not replay packets.", ""]
    lines += [f"- {item}" for item in report["limitations"]]
    return "\n".join(lines) + "\n"


def publish(report, destination, extra_markdown=""):
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(f"report destination already exists: {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=destination.parent, prefix=".report-") as staging:
        folder = Path(staging)
        (folder / "report.json").write_text(json.dumps(report, indent=2, allow_nan=False) + "\n",
                                            encoding="utf-8")
        (folder / "report.md").write_text(markdown(report) + extra_markdown, encoding="utf-8")
        folder.rename(destination)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="JSONL from profile_forwarding_tls.py")
    parser.add_argument("--output-dir", type=Path, required=True, help="new report directory")
    args = parser.parse_args()
    try:
        publish(summarize(args.input.read_bytes()), args.output_dir)
    except (OSError, ValueError, OverflowError) as error:
        print(f"DoT report rejected: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
