"""Capture the pinned Technitium results for the two Q040 DS-cut cases.

Run only in a fresh loopback-only network namespace. The original process,
private build output and per-trial logs remain under ignored ``.reference``.
"""

import argparse
import gzip
import json
import os
import resource
import subprocess
import traceback
from pathlib import Path

import cryptography
import dns
import dns.rcode

from capture_signed_original import build, trial
from compare_policy_lists import require
from denial_corpus_cases import ROOT, sha
from denial_handoff_fixture import generate, schedule
from replay_native_stale_referral import require_isolated_namespace
from signed_original_cases import sources


CASE_SUFFIXES = ("child-apex-no-ds", "mixed-parent-child")
EXTRA_SOURCES = (
    "tools/reference/capture_ds_cut_original.py",
    "tools/reference/capture_signed_original.py",
    "tools/reference/denial_handoff_fixture.py",
    "tools/reference/signed_original_cases.py",
)


def cases():
    selected = [case for case in schedule() if case["case_suffix"] in CASE_SUFFIXES]
    require(tuple(case["case_suffix"] for case in selected) == CASE_SUFFIXES,
            "Q040 DS-cut cases differ")
    return selected


def build_runner(private: Path, output: Path):
    dotnet, driver = build(private, output)
    source = output / "src/ResolverSignedHost.cs"
    content = source.read_text()
    marker = "var folder = Directory.GetCurrentDirectory();"
    require(content.count(marker) == 1, "pinned resolver host setup changed")
    source.write_text(content.replace(
        marker,
        marker + '\nDirectory.CreateDirectory(Path.Combine(folder, "zones"));',
        1,
    ))
    directory = output.resolve()
    source_dir = source.parent.resolve()
    with (output / "build.log").open("wb") as log:
        subprocess.run(
            [dotnet, "build", "ResolverValidation.csproj", "-c", "Release",
             "-p:RestoreLockedMode=true", "-p:Deterministic=true", "-p:EnableSourceLink=false",
             f"-p:PathMap={source_dir}=/_/project",
             f"-p:ReferenceBin={private / 'DnsServer/DnsServerCore/bin/Release'}",
             "-o", directory / "bin", "--disable-build-servers"],
            cwd=source_dir,
            stdout=log,
            stderr=subprocess.STDOUT,
            check=True,
            timeout=120,
        )
    return dotnet, driver, sha(source.read_bytes())


def capture(private: Path, output: Path) -> None:
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    require_isolated_namespace()
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    bound = sources(commit, True, extra=EXTRA_SOURCES)
    output.mkdir(parents=True, exist_ok=False)
    dotnet, driver, overlay_source_sha = build_runner(private, output)
    driver_sha = sha(driver.read_bytes())
    selected = cases()
    orders = (("forward", selected), ("reverse", list(reversed(selected))))
    rows = []
    with (output / "trials.jsonl").open("x") as log:
        index = 0
        for order, ordered_cases in orders:
            order_rows = []
            for case in ordered_cases:
                item = ("corpus", f"{case['case_id']}:base", (case, "base"))
                row = trial((dotnet, driver), output, index, item, (generate(case),))
                for reply in row["replies"]:
                    reply["rcode"] = dns.rcode.to_text(reply["flags"] & 0xF)
                log.write(json.dumps(row, separators=(",", ":")) + "\n")
                log.flush()
                order_rows.append(row)
                index += 1
                print(order, case["case_suffix"],
                      [(reply["phase"], reply["rcode"], bool(reply["flags"] & 0x20),
                        len(reply["peer"])) for reply in row["replies"]], flush=True)
            rows.append({"order": order, "rows": order_rows})
    process_ids = [row["identity"]["pid"] for current in rows for row in current["rows"]]
    require(len(process_ids) == len(set(process_ids)) == 4,
            "original resolver process was reused")
    require(sources(commit, True, extra=EXTRA_SOURCES) == bound
            and driver_sha == sha(driver.read_bytes()), "reference inputs changed during capture")
    report = {
        "schema": 1,
        "role": "pinned-technitium-original",
        "source_commit": commit,
        "source_files": bound,
        "candidate_handoff_sha256": sha(
            (ROOT / "evidence/s05/denial-handoff/37f77426-report.json.gz").read_bytes()),
        "candidate_handoff_capture": "37f77426a84d1164724bd4173804d2fe23765401",
        "driver_sha256": driver_sha,
        "driver_source_overlay_sha256": overlay_source_sha,
        "reference_build_sha256": sha((ROOT / "evidence/s00/current/rebuild.json").read_bytes()),
        "versions": {"dnspython": dns.__version__, "cryptography": cryptography.__version__},
        "processes": len(process_ids),
        "unique_processes": len(set(process_ids)),
        "orders": rows,
    }
    encoded = json.dumps(report, sort_keys=True, separators=(",", ":")).encode()
    (output / "report.json.gz").write_bytes(gzip.compress(encoded, mtime=0))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--private", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    try:
        capture(args.private.resolve(), output)
    except BaseException:
        if output.is_dir():
            (output / "failure.txt").write_text(traceback.format_exc())
        raise
