"""Paired DNSCrypt transport replay. Host reservation is external to this driver."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import statistics
import subprocess
import tempfile

from benchmark import issue, local, address, stats

PHASES = {"cold": (1,40), "warm": (1,500), "control": (4,800),
          "parallel": (8,800), "burst": (32,256), "recovery": (1,150)}


def digest(file):
    return hashlib.sha256(file.read_bytes()).hexdigest()


def measure(args):
    available = sorted(os.sched_getaffinity(0))
    if len(available) < 4:
        raise ValueError("Four logical CPUs required for disjoint client/server sets")
    client, server = available[:2], available[2:4]
    paths = dict(baseline=args.baseline / "tdnsd", candidate=args.candidate / "tdnsd",
                 driver=args.driver, issuer=args.candidate / "tdns-dnscrypt-key")
    hashes = {k: digest(v) for k,v in paths.items()}
    if hashes["baseline"] == hashes["candidate"]:
        raise ValueError("Identical executables")
    result = dict(sha256=hashes, server=server, client=client, samples=[])
    for repeat in range(6):
        for proto in ["udp", "tcp"]:
            with tempfile.TemporaryDirectory() as work:
                root = Path(work)
                up = address()
                stamp = issue(root, paths["issuer"], "up", up)
                order = ["baseline", "candidate"]
                if repeat % 2:
                    order.reverse()
                for variant in order:
                    os.sched_setaffinity(0, server)
                    try:
                        with local(root, paths[variant].parent, up, stamp) as child:
                            if sorted(os.sched_getaffinity(child.pid)) != server:
                                raise RuntimeError("Unexpected server affinity")
                            os.sched_setaffinity(0, client)
                            before, _ = stats(child.pid)
                            output = subprocess.check_output([paths["driver"], "measure", stamp, proto],
                                                             text=True, timeout=30)
                            after, peak = stats(child.pid)
                    finally:
                        os.sched_setaffinity(0, available)
                    result["samples"].append(dict(run=repeat, transport=proto, variant=variant,
                        cpu_ms=(after-before)*1000/os.sysconf("SC_CLK_TCK"), peak_kib=peak,
                        phases=list(map(json.loads, output.splitlines()))))
    return result


def compare(report):
    if set(report["client"]) & set(report["server"]):
        raise ValueError("CPU sets overlap")
    runs = {}
    for trial in report["samples"]:
        key = trial["transport"], trial["variant"], trial["run"]
        if key in runs or [r["phase"] for r in trial["phases"]] != list(PHASES):
            raise ValueError("Duplicate run or wrong phase sequence")
        runs[key] = {}
        for r in trial["phases"]:
            if (r["workers"],r["sent"]) != PHASES[r["phase"]] or not (
                    0 <= r["lost"] == sum(r["errors"].values()) < r["sent"]
                    and r["qps"] > 0 and 0 < r["p50_us"] <= r["p95_us"] <= r["p99_us"]):
                raise ValueError("Invalid sample")
            runs[key][r["phase"]] = r
    if set(runs) != {(t,v,i) for t in ("udp","tcp") for v in ("baseline","candidate") for i in range(6)}:
        raise ValueError("Incomplete paired run")
    for t in ("udp","tcp"):
        for phase in PHASES:
            a = [runs[t,"baseline",i][phase] for i in range(6)]
            b = [runs[t,"candidate",i][phase] for i in range(6)]
            def ratio(field):
                return statistics.median(y[field]/x[field] for x,y in zip(a,b))
            yield dict(link=t, phase=phase, baseline_loss=sum(x["lost"] for x in a),
                       candidate_loss=sum(x["lost"] for x in b), sent=sum(x["sent"] for x in b),
                       qps_ratio=ratio("qps"), p95_ratio=ratio("p95_us"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--driver", type=Path)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if args.check:
        data = json.loads(args.output.read_text())
    else:
        for name in ("baseline","candidate","driver"):
            if not getattr(args,name):
                parser.error("Supply both build directories and driver")
            setattr(args,name,getattr(args,name).resolve())
        with args.output.open("x") as f:
            data = measure(args)
            json.dump(data, f)
            f.write("\n")
    for row in compare(data):
        print(json.dumps(row))
