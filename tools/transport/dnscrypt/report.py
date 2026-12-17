"""Render median per-run statistics and pooled losses from the benchmark."""
import collections
import json
from statistics import median
import sys


def report(rows):
    groups = collections.defaultdict(list)
    for row in rows:
        groups[row["server"], row["transport"]].append(row)
    assert set(groups) == {(s, t) for s in ["tdnsd", "proxy-tdnsd", "dnsdist", "unbound"]
                           for t in ["udp", "tcp"]}
    print("| Server | Link | Cold p50 | Warm p50/p95/p99 | 8 workers QPS | Lost at 4/8/32 | Recovery p95 | CPU ms | Peak KiB |")
    print("|---|---|---:|---:|---:|---:|---:|---:|---:|")
    for (server, proto), group in sorted(groups.items()):
        assert sorted(row["run"] for row in group) == [1, 2, 3]
        phases = collections.defaultdict(list)
        counts = dict(cold=40, warm=500, control=800, parallel=800, burst=256, recovery=150)
        if server == "proxy-tdnsd":
            del counts["cold"]
        for row in group:
            assert [p["phase"] for p in row["phases"]] == list(counts)
            for p in row["phases"]:
                assert p["sent"] == counts[p["phase"]]
                assert p["lost"] == sum(p["errors"].values())
                if p["phase"] in ("cold", "warm", "recovery"):
                    assert not p["lost"]
                phases[p["phase"]].append(p)

        def mid(phase, field):
            return median(p[field] for p in phases[phase])

        cold = mid("cold", "p50_us") if "cold" in phases else "n/a"
        warm = "/".join(str(mid("warm", f"p{i}_us")) for i in [50, 95, 99])
        lost = "/".join(str(sum(p["lost"] for p in phases[s])) for s in ("control", "parallel", "burst"))
        cpu = median(row["cpu_ms"] for row in group)
        peak = max(row["peak_kib"] for row in group)
        print(f'| {server} | {proto} | {cold} | {warm} | {mid("parallel", "qps")} | {lost} | '
              f'{mid("recovery", "p95_us")} | {cpu:g} | {peak} |')


if __name__ == "__main__":
    report(map(json.loads, sys.stdin))
