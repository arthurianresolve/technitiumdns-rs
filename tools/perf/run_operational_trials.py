"""Publish a combined report after all isolated, correctness-checked scenarios complete."""
import argparse
from contextlib import redirect_stdout
import json
import os
from pathlib import Path
import re
import subprocess
import statistics
import sys
import tempfile

import check_dot_reuse
import check_route_limits
from profile_forwarding_tls import ROOT, git, sha256
from report_forwarding_tls import latency_summary, publish, summarize
import socket_trial


def pressure(binary):
    # The historical service module is digest-pinned by ECS evidence. Use the
    # current recursive observer and keep its positional daemon argument private.
    code = ("from replay_recursive_service import recursive_observer, service\n"
            "with recursive_observer(): service.pressure()")
    output = subprocess.check_output([sys.executable, "-B", "-c", code, binary],
                                     cwd=ROOT / "tools/reference", text=True, timeout=30)
    print(output, file=sys.stderr, end="")
    match = re.fullmatch(r"Q025 (\d+) cold lookups, (\d+) excess requests, (\d+) held workers in sequence, "
                         r"p99_us (\d+) recovery_us (\d+) baseline/end/peak_KiB (\d+) (\d+) (\d+)\s*", output)
    if not match:
        raise ValueError("unrecognized pressure trial result")
    return dict(zip(("cold_queries", "excess_unanswered", "held_windows", "p99_us", "recovery_us",
                     "baseline_kib", "end_kib", "peak_kib"), map(int, match.groups()), strict=True))


def recency_results(output):
    # Independent counts for 32,768 accesses and a 64-entry cache. In the
    # hot/scan mix a quarter of the keys are unique and 32 keys recur.
    expected = {"resident": (32, 32), "scan": (32768, 32768), "hot_scan": (14336, 8224)}
    lines = output.splitlines()
    order = [(trace, pair, policy) for trace in expected for pair in range(4)
             for policy in (("fifo", "promote") if pair % 2 == 0 else ("promote", "fifo"))]
    rows = []
    for line, (trace, pair, policy) in zip(lines, order, strict=True):
        name, run, variant, accesses, misses, writes, elapsed = line.split()
        fifo_misses, promoted_misses = expected[trace]
        count = fifo_misses if policy == "fifo" else promoted_misses
        if ((name, int(run), variant) != (trace, pair, policy) or int(accesses) != 32768
                or int(misses) != count or int(writes) != (32768 if policy == "promote" else count)
                or int(elapsed) <= 0):
            raise ValueError(f"cache recency observations differ: {line}")
        rows.append(dict(trace=trace, pair=pair, policy=policy, accesses=int(accesses),
                         misses=int(misses), writes=int(writes), elapsed_ns=int(elapsed)))
    return rows


def cache_trial(binary, folder):
    cache = folder / "positive.cache"
    lines = subprocess.check_output([binary, cache], text=True, timeout=30).splitlines()
    rows = []
    for line in lines:
        match = re.fullmatch(r"v6=(true|false) entries=(\d+) reverse=(true|false) ns/lookup=(\d+)", line)
        if not match:
            raise ValueError(f"unexpected ECS measurement: {line}")
        family, entries, reverse, latency = match.groups()
        rows.append(dict(ipv6=family == "true", entries=int(entries), reverse=reverse == "true",
                         ns_per_lookup=int(latency)))
    observed = [(r["ipv6"], r["entries"], r["reverse"]) for r in rows]
    if observed != [(v6, n, rev) for v6 in (False, True) for n in (1, 8, 16, 32, 64) for rev in (False, True)]:
        raise ValueError("incomplete or unexpected ECS selection sweep")
    restart = subprocess.check_output([binary, cache, "restore"], text=True, timeout=5).strip()
    if restart != ("positive restart ttl=40 expired=1 rejected_contexts=6 rejected_policies=2 "
                   "disabled=pass rollback=pass overflow=pass budget=pass malformed=6"):
        raise ValueError("positive restart observations differ")
    recency = subprocess.check_output([binary, "--recency"], text=True, timeout=30)
    return dict(lookups_per_row=200_000, selection=rows, restart=restart, recency=recency_results(recency))


def warm_cache_report(path, binary_sha256, harness_sha256, candidate_commit):
    report = json.loads(path.read_text())
    if (not isinstance(report, dict) or report.get("schema") != 3
            or report.get("case") != "S15-IO-001"
            or report.get("candidate_commit") != candidate_commit
            or report.get("binary_sha256") != binary_sha256
            or report.get("harness_sha256") != harness_sha256):
        raise ValueError("warm-cache case, candidate, daemon or harness identity differs")
    views = ["view-a", "view-b"]
    if report.get("views") != views:
        raise ValueError("warm-cache view coverage differs")
    rows = report.get("rows")
    expected_names = ["positive.cache.example", "negative.cache.example"]
    expected_rows = [(view, name) for view in views for name in expected_names]
    if not isinstance(rows, list) or len(rows) != len(expected_rows):
        raise ValueError("positive and negative warm-cache rows are required for both views")
    expected_peers = {view: {name: 1 for name in expected_names} for view in views}

    def valid_peer_counts(observed):
        return (isinstance(observed, dict) and set(observed) == set(views)
                and all(isinstance(observed[view], dict)
                        and set(observed[view]) == set(expected_names)
                        and all(type(observed[view][name]) is int
                                and observed[view][name] == expected_peers[view][name]
                                for name in expected_names)
                        for view in views))

    all_query_ids = []
    for row, (view, name) in zip(rows, expected_rows, strict=True):
        if (not isinstance(row, dict) or row.get("name") != name
                or type(row.get("warm_queries")) is not int
                or row["warm_queries"] < 2 or type(row.get("elapsed_ns")) is not int
                or row["elapsed_ns"] <= 0 or not valid_peer_counts(row.get("peer_before"))
                or not valid_peer_counts(row.get("peer_after")) or row.get("view") != view
                or row.get("transport") != "udp" or row.get("binary_sha256") != binary_sha256):
            raise ValueError(f"warm-cache row differs for {view}/{name}")
        samples = row.get("samples")
        if not isinstance(samples, list) or len(samples) != row["warm_queries"]:
            raise ValueError(f"warm-cache interval samples differ for {view}/{name}")
        query_ids = []
        ttls = []
        for offset, sample in enumerate(samples):
            if (not isinstance(sample, dict) or sample.get("query_id") is None
                    or type(sample.get("query_id")) is not int
                    or not 5 <= sample["query_id"] <= 65535
                    or type(sample.get("elapsed_ns")) is not int
                    or sample["elapsed_ns"] <= 0
                    or type(sample.get("remaining_ttl")) is not int
                    or not 1 <= sample["remaining_ttl"] <= 60
                    or sample.get("view") != view
                    or sample.get("transport") != row["transport"]
                    or sample.get("binary_sha256") != binary_sha256
                    or not valid_peer_counts(sample.get("peer_before"))
                    or not valid_peer_counts(sample.get("peer_after"))):
                raise ValueError(f"warm-cache interval differs for {view}/{name} sample {offset}")
            query_ids.append(sample["query_id"])
            ttls.append(sample["remaining_ttl"])
        if query_ids != list(range(query_ids[0], query_ids[0] + len(query_ids))):
            raise ValueError(f"warm-cache interval query IDs are not consecutive for {view}/{name}")
        all_query_ids.extend(query_ids)
        if ttls != sorted(ttls, reverse=True):
            raise ValueError(f"warm-cache remaining TTL increased for {view}/{name}")
        if row["elapsed_ns"] != sum(sample["elapsed_ns"] for sample in samples):
            raise ValueError(f"warm-cache interval timing total differs for {view}/{name}")
    if len(all_query_ids) != len(set(all_query_ids)):
        raise ValueError("warm-cache timed query IDs are not unique across views and answer types")
    if len({row["warm_queries"] for row in rows}) != 1:
        raise ValueError("warm-cache workloads differ")
    return report


def operational_markdown(results):
    sockets = results["socket"]
    lines = ["", "## Verified UDP loopback batches", "",
             "| Scenario | Offered | Verified | Unanswered | Peer queries | Replies/s | p99 µs | CPU µs/reply | Peak RSS KiB |",
             "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"]
    for row in sockets["scenarios"]:
        batches = row["batches"]
        replies = sum(b["replies"] for b in batches)
        latencies = [us for b in batches for us in b["latency_us"]]
        rate = replies * 1e9 / sum(b["elapsed_ns"] for b in batches)
        cpu = row["cpu_ticks"] * 1e6 / sockets["clock_ticks_per_second"] / replies
        lines.append(f"| {row['scenario']} | {sum(b['offered'] for b in batches)} | {replies} | "
                     f"{sum(len(b['unanswered_ids']) for b in batches)} | {sum(b['upstream'] for b in batches)} | "
                     f"{rate:.1f} | {latency_summary(latencies)['p99_us']} | {cpu:.1f} | {row['process_peak_kib']} |")
    lines += ["", "| Held batch | Offered | Upstream admissions | Verified replies | Unanswered IDs |",
              "| --- | ---: | ---: | ---: | --- |"]
    for row in sockets["scenarios"]:
        if row["scenario"] in ("single", "distributed"):
            for batch in row["batches"]:
                ids = ", ".join(map(str, batch["unanswered_ids"])) or "none"
                lines.append(f"| {row['scenario']} | {batch['offered']} | {batch['upstream']} | "
                             f"{batch['replies']} | {ids} |")
    p, tls, proxy = results["pressure"], results["tls_lifecycle"], results["proxy"]
    lines += ["", "## Timed warm-cache peer gate", "",
              "| View | Transport | Answer | Verified warm replies | Peer queries during timing | Elapsed ms |",
              "| --- | --- | --- | ---: | ---: | ---: |"]
    for row in results["warm_cache"]["rows"]:
        name = row["name"]
        delta = sum(row["peer_after"][view][name] - row["peer_before"][view][name]
                    for view in row["peer_before"])
        lines.append(f"| {row['view']} | {row['transport']} | {name} | {row['warm_queries']} | "
                     f"{delta} | {row['elapsed_ns'] / 1e6:.2f} |")
    lines += ["", "Rates use send-through-last-verified-reply batch windows. Each warm-cache row uses "
              "a source-selected UDP view with its own deterministic peer; both peers are checked before "
              "and after every timed sample. The single-IP and distributed "
              "trials include an intentional peer hold. Child CPU uses kernel clock ticks and can round to zero. "
              "Peak RSS is the process high-water mark through each scenario.",
              "", "## Lifecycle, admission and recovery", "",
              f"- Two DoT views produced {tls['verified_replies']} verified replies, {tls['upstream_queries']} "
              f"upstream queries and {tls['tls_handshakes']} handshakes including idle reconnection.",
              f"- PROXY admission returned {proxy['replies']} of {proxy['requests']} replies with "
              f"{proxy['peer_queries']} upstream queries.",
              f"- The bounded cache completed {p['cold_queries']} cold queries. {p['excess_unanswered']} excess "
              f"requests went unanswered in {p['held_windows']} held-worker windows. "
              f"Recovery took {p['recovery_us']} µs. Peak RSS was {p['peak_kib']} KiB."]
    for row in results["health"]:
        lines.append(f"- With forwarder health {'enabled' if row['enabled'] else 'disabled'}, "
                     f"{row['replies']} replies completed with {row['failing_calls']} failed peer calls. "
                     f"The recovery request took {row['recovery_us']} µs.")
    lines += ["", "## ECS selection and synthetic positive restart", "",
              "| Entries | IPv4 forward / reverse (ns/lookup) | IPv6 forward / reverse (ns/lookup) |",
              "| ---: | ---: | ---: |"]
    cache = results["cache"]
    lookup = {(r["entries"], r["ipv6"], r["reverse"]): r["ns_per_lookup"] for r in cache["selection"]}
    for n in (1, 8, 16, 32, 64):
        lines.append(f"| {n} | {lookup[n, False, False]} / {lookup[n, False, True]} | "
                     f"{lookup[n, True, False]} / {lookup[n, True, True]} |")
    lines += ["", f"Each cell uses {cache['lookups_per_row']:,} lookups. The synthetic restart retained "
              "a 40-second TTL and dropped an expired sibling. It rejected six changed namespaces, "
              "two policy changes with reused counters, six malformed snapshots, disabled restore, "
              "clock rollback, deadline overflow and insufficient budget."]
    lines += ["", "## Cache recency trial", "",
              "| Trace | Policy | Misses | Cache writes | Median ns/access |",
              "| --- | --- | ---: | ---: | ---: |"]
    for trace in ("resident", "scan", "hot_scan"):
        for policy in ("fifo", "promote"):
            rows = [r for r in cache["recency"] if r["trace"] == trace and r["policy"] == policy]
            median = statistics.median(r["elapsed_ns"] / r["accesses"] for r in rows)
            lines.append(f"| {trace} | {policy} | {rows[0]['misses']} | {rows[0]['writes']} | {median:.1f} |")
    lines += ["", "Each row summarizes four fresh caches with 32,768 accesses each, alternating policy order. "
              "A write is one cache insertion or replacement. The trial measures cache operations and excludes "
              "upstream resolution time. Promotion by reinsertion is development-only."]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--cache-trial", required=True, type=Path)
    parser.add_argument("--profile", required=True, type=Path)
    parser.add_argument("--warm-cache", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    args = parser.parse_args()
    if {line.split(":")[0].strip() for line in Path("/proc/net/dev").read_text().splitlines()[2:]} != {"lo"}:
        parser.error("run in a disposable loopback-only network namespace")
    binary, cache = args.binary.resolve(strict=True), args.cache_trial.resolve(strict=True)
    report = summarize(args.profile.read_bytes())
    p = report["provenance"]
    identity = (git("rev-parse", "HEAD"), bool(git("status", "--porcelain")), sha256(binary),
                sha256(ROOT / "Cargo.lock"), sha256(ROOT / "tools/perf/profile_forwarding_tls.py"))
    if identity != tuple(p[k] for k in ("commit", "dirty", "binary_sha256", "lock_sha256", "harness_sha256")):
        parser.error("profile and operational trial build or source identities differ")
    report["operational_provenance"] = dict(cache_binary_sha256=sha256(cache),
                                            affinity=sorted(os.sched_getaffinity(0)),
                                            runner_sha256=sha256(__file__))
    results = {"warm_cache": warm_cache_report(
        args.warm_cache, sha256(binary), sha256(ROOT / "tools/perf/check_warm_cache.py"),
        git("rev-parse", "HEAD"))}
    with tempfile.TemporaryDirectory() as temporary:
        folder = Path(temporary)
        for key, collect in (
            ("socket", lambda: socket_trial.run(binary, folder)),
            ("pressure", lambda: pressure(binary)),
            ("tls_lifecycle", lambda: check_dot_reuse.lifecycle(binary, folder)),
            ("proxy", lambda: check_route_limits.fairness(binary)),
            ("health", lambda: [check_route_limits.health(binary, folder, switch) for switch in (False, True)]),
            ("cache", lambda: cache_trial(cache, folder)),
        ):
            with redirect_stdout(sys.stderr):
                result = collect()
            results[key] = result
            print(json.dumps({"scenario": key, "result": result}, allow_nan=False), flush=True)
    report["operations"] = results
    publish(report, args.output_dir, operational_markdown(results))


if __name__ == "__main__":
    main()
