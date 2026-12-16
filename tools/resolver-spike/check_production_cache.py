#!/usr/bin/env python3
"""Compare the S05 signed warm-cache probe with the pinned original capture."""

import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
ORIGINAL = ROOT / "evidence/s05/resolver-validation-reference.json"
CANDIDATE = ROOT / "evidence/s05/resolver-spike-production-cache.json"
FIELDS = ("rcode", "ad", "cd", "answers", "addresses", "signatures", "ede", "dnssec_ok")
SCENARIOS = ("signed", "altered_signature", "wrong_delegation_key", "insecure_delegation")


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def compare(original_path=ORIGINAL, candidate_path=CANDIDATE):
    original = json.loads(original_path.read_text())
    candidate = json.loads(candidate_path.read_text())
    relevant = [
        trial for trial in original["trials"]
        if trial["validation"] and trial["scenario"] in SCENARIOS
    ]
    source = {trial["scenario"]: trial for trial in relevant}
    observed = {trial["scenario"]: trial for trial in candidate["trials"]}
    if (len(relevant) != len(SCENARIOS) or len(candidate["trials"]) != len(SCENARIOS)
            or set(source) != set(SCENARIOS) or set(observed) != set(SCENARIOS)):
        raise ValueError("missing or duplicate signed scenario")
    findings = []
    for scenario in SCENARIOS:
        trial = observed[scenario]
        phases = {reply["phase"]: reply for reply in source[scenario]["replies"]}
        if not {"cold", "warm"} <= set(phases):
            raise ValueError(f"missing original phase: {scenario}")
        for phase in ("cold", "warm"):
            for field in FIELDS:
                expected = phases[phase][field]
                actual = trial[phase][field]
                if actual != expected:
                    findings.append({"scenario": scenario, "phase": phase,
                                     "field": field, "original": expected, "candidate": actual})
        cold = phases["cold"]["peer_queries"]
        warm_delta = phases["warm"]["peer_queries"] - cold
        for phase, expected in (("cold", cold), ("warm", warm_delta)):
            actual = trial[f"{phase}_peer_queries"]
            if actual != expected:
                findings.append({"scenario": scenario, "phase": phase,
                                 "field": "peer_queries", "original": expected, "candidate": actual})
    expected_gap = [{"scenario": "insecure_delegation", "phase": "cold",
                     "field": "peer_queries", "original": 7, "candidate": 8}]
    if findings != expected_gap:
        raise ValueError(f"unexpected comparison findings: {findings!r}")
    return {
        "case": "S05-FORWARD-002",
        "original_sha256": sha256(original_path),
        "candidate_sha256": sha256(candidate_path),
        "matched_reply_fields": len(SCENARIOS) * 2 * len(FIELDS),
        "matched_peer_count_fields": len(SCENARIOS) * 2 - len(findings),
        "open_gaps": findings,
        "status": "partial; S05/Q033 open",
    }


if __name__ == "__main__":
    try:
        print(json.dumps(compare(), indent=2))
    except (OSError, KeyError, ValueError, TypeError) as error:
        print(f"production cache comparison failed: {error}", file=sys.stderr)
        sys.exit(1)
