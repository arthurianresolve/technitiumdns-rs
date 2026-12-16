#!/usr/bin/env python3
"""Compare the standalone Rust queue trial with pinned original-server observations."""

import copy
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
CANDIDATE = ROOT / "evidence/s05/resolver-spike-admission.json"
REFERENCES = (
    ROOT / "evidence/s05/resolver-view-admission-reference.json",
    ROOT / "evidence/s05/resolver-view-admission-reverse-reference.json",
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def compare(candidate, originals):
    require(candidate.get("mode") == "bounded-forwarding-admission", "candidate mode")
    trials = candidate.get("trials", [])
    require(len(trials) == 4, "candidate trial count")
    seen = set()
    for trial in trials:
        view = trial["active_view"]
        label = (trial["backend"], view)
        require(label not in seen and label[0] in ("hickory", "mock") and view in (0, 1), "trial identity")
        seen.add(label)
        original = originals[view]
        require(trial["case"] == original["case"] == "S05-ADMISSION-001", "case ID")
        capacity = trial["capacity"]
        retained = trial["retained_after_last_held_waiter"]
        drained = trial["after_drain"]
        retry = trial["after_retry"]
        require(capacity["workers"] == original["tasks_at_capacity"], "occupied work at capacity")
        require(trial["queued_at_capacity"] == original["queue_at_capacity"], "queued work at capacity")
        require(trial["active_at_capacity"] == 1, "active work at capacity")
        require(capacity["waiters"] == 51 and capacity["started"] == 51, "capacity accounting")
        require(retained["workers"] == original["tasks_after_cancel"], "retained work after disconnect")
        require(trial["queued_after_last_held_waiter"] == original["queue_after_cancel"], "retained queue after disconnect")
        require(trial["active_after_last_held_waiter"] == 1 and retained["waiters"] == 50, "retained waiter accounting")
        require(drained["workers"] == original["tasks_after_drain"] == 0, "task cleanup")
        require(retry["workers"] == 0 and retry["waiters"] == 0, "retry cleanup")
        require(retry["peak_workers"] == 51 and retry["peak_waiters"] == 52, "peak accounting")
        require(retry["completed"] == 52 and retry["cancelled"] == retry["expired"] == retry["stopped"] == 0, "completion accounting")
        require(trial["excluded_view_rejected"] and trial["distinct_name_rejected"], "overflow rejection")
        require(trial["excess_waiter_rejected"] and trial["same_key_waiter_timed_out"], "waiter rejection and deadline")
        require(trial["peer_requests_at_capacity"] == 0, "early peer request")
        require(original["overflow_had_no_reply"] and original["cancel_had_no_reply"], "original wire observation")
        for field in ("held_peer", "retry_peer"):
            observed = trial[field]
            reference = original[field]
            require(observed["peer"] == reference["peer"].split(":")[0], f"{field} identity")
            require(observed["question"].rstrip(".") == reference["name"], f"{field} question")
            require(observed["record_type"] == "A", f"{field} type")
        require(trial["retry_answer"] == original["retry"]["answer"], "retry answer")
        names = [name.rstrip(".") for name in trial["drained_names"]]
        expected = sorted(record["name"] for record in original["drained_peer"])
        require(names == expected and len(set(names)) == 50, "drained question set")
    require(len(seen) == 4, "missing backend or active view")


def main():
    candidate = json.loads(CANDIDATE.read_text())
    originals = [json.loads(path.read_text())["trials"][0] for path in REFERENCES]
    compare(candidate, originals)
    for field, replacement in (("peer", "127.0.0.99"), ("question", "wrong.lab.example.com.")):
        changed = copy.deepcopy(candidate)
        changed["trials"][0]["retry_peer"][field] = replacement
        try:
            compare(changed, originals)
        except ValueError:
            pass
        else:
            raise ValueError(f"negative control accepted changed {field}")
    changed = copy.deepcopy(candidate)
    changed["trials"][0]["after_retry"]["workers"] = 1
    try:
        compare(changed, originals)
    except ValueError:
        pass
    else:
        raise ValueError("negative control accepted an occupied slot")
    print("4 Rust admission trials matched pinned capacity, route, drain and retry observations; 3 controls rejected")


if __name__ == "__main__":
    main()
