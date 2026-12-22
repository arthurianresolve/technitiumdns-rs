"""Run S05 cache and retry workloads on the digest-checked .NET reference."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import select
import socket
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/perf"))
from forwarder_trials import LOCAL, cache_traffic, endpoint, failure_traffic, pair_config, udp
from compare_resolver_multi_target import expected_assemblies


@contextmanager
def original(runner, outer_namespace, settings, record):
    listener = (LOCAL, 53054)
    with tempfile.TemporaryDirectory() as tmp:
        spec = Path(tmp) / "inputs.json"
        spec.write_text(json.dumps(dict(listener=f"{LOCAL}:53054", **settings)))
        cmd = [ROOT / ".reference/dotnet/dotnet", runner, outer_namespace,
               ROOT / "evidence/s00/review-2026-12-15/reproduction.json",
               ROOT / "evidence/s04/core-wire-reference.json", spec, "0",
               expected_assemblies()["AdvancedForwardingApp"], tmp, "--forwarder-trial"]
        with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as proc:
            try:
                if not select.select([proc.stdout], [], [], 10)[0]:
                    raise TimeoutError("reference listener startup")
                ready = json.loads(proc.stdout.readline())
                loaded = {item["identity"].split(", ", 1)[0]: item["sha256"] for item in ready["assemblies"]}
                assert loaded == expected_assemblies() and ready["runtime"] == "10.0.16"
                assert ready["process"] == proc.pid and ready["listener"] == f"{LOCAL}:53054"
                record.update(assemblies=loaded, runtime=ready["runtime"], process=proc.pid)
                yield listener, proc.pid
                out, _ = proc.communicate("\n", timeout=10)
                assert proc.returncode == 0
                record.update(json.loads(out))
            finally:
                if proc.poll() is None:
                    proc.kill()


def validate_pair(first, second):
    pids = set()
    for report in (first, second):
        for run in report.values():
            assert run["assemblies"] == expected_assemblies() and run["runtime"] == "10.0.16"
            pid = run["process"]
            assert type(pid) is int and pid > 0 and pid not in pids
            pids.add(pid)
        cache = report["cache"]
        assert cache["retained_entries"] == 1056
        phases = cache["phases"]
        for phase, counts in [("prime", (32, 32, 0)), ("pressure", (4096, 0, 1024)), ("recovery", (128, 0, 0))]:
            assert tuple(phases[phase][key] for key in ("answers", "hot_peer_calls", "unique_peer_calls")) == counts
        rows = report["backoff"]["rows"]
        assert len(rows) == 7 and report["backoff"]["retained_entries"] == 3
        assert [(row["key"], row["winner"]) for row in rows] == [(1,"b"), (1,"b"), (2,"a"), (1,"a"), (1,"a"), (1,"b"), (1,"a")]
        for i, row in enumerate(rows):
            assert (row["peer_a"], row["peer_b"], row["ttl"]) == (1, 1, 30)
            assert row["view"] == ("127.0.0.2" if i == 3 else LOCAL)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runner", type=Path, help="built ResolverViews.dll")
    parser.add_argument("outer_namespace", help="network namespace identity before unshare")
    args = parser.parse_args()
    if not __debug__ or {n for _, n in socket.if_nameindex()} != {"lo"} or os.readlink("/proc/self/ns/net") == args.outer_namespace:
        raise RuntimeError("run in a fresh loopback-only namespace with assertions enabled")
    result = {"cache": {}, "backoff": {}}
    with udp() as peer, udp() as client:
        with original(args.runner, args.outer_namespace, {"peer": endpoint(peer)}, result["cache"]) as (listener, pid):
            result["cache"].update(cache_traffic(peer, client, listener, pid))
    with udp() as a, udp() as b, udp() as client, socket.socket(type=socket.SOCK_DGRAM) as other:
        other.bind(("127.0.0.2", 0))
        other.settimeout(3)
        with original(args.runner, args.outer_namespace, {"route": pair_config(a, b)}, result["backoff"]) as (listener, _):
            result["backoff"]["rows"] = failure_traffic(a, b, client, other, listener, False, reference=True)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
