"""Loopback transport comparison. Keep timings separate from conformance."""
import contextlib
import time
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
from chain import address, issue, reference, run, proxy_service


def local(root, bins, up, stamp):
    zone = dict(origin="lab.example.com.", primary="ns.lab.example.com.", serial=1,
                records=[dict(name="probe.lab.example.com.", type="A", value="192.0.2.9", ttl=60)])
    (root / "zone.json").write_text(json.dumps(dict(generation=1, locally_served_zones=True, zones=[zone])))
    return run(root, bins / "tdnsd", "--admin-listen", "127.0.0.1:0",
               "--dnscrypt-stamp", stamp, "--dnscrypt-bundle", "up",
               "--dnscrypt-listen", up, "--authority-config", "zone.json")


def stats(pid):
    proc = Path("/proc") / str(pid)
    fields = (proc / "stat").read_text().split()
    rss = next(line for line in (proc / "status").read_text().splitlines() if line.startswith("VmHWM"))
    return int(fields[13]) + int(fields[14]), int(rss.split()[1])


def sample(bins, peer, server, proto, repeat):
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        up = address()
        stamp = issue(root, bins / "tdns-dnscrypt-key", "up", up)
        raw = (root / "up").read_bytes()
        (root / "cert").write_bytes(raw[:124])
        (root / "key").write_bytes(raw[124:])
        indirect = server == "proxy-tdnsd"
        service = local(root, bins, up, stamp) if indirect or server == "tdnsd" else reference(root, server, up, address())
        with service as child, contextlib.ExitStack() as stack:
            extra = []
            if indirect:
                proxy = address()
                client = stack.enter_context(proxy_service(root, proxy, up, address(), stamp, proto=="tcp"))
                time.sleep(1)
                extra = [proxy]
                cpu, _ = stats(client.pid)
            before, _ = stats(child.pid)
            result = sp.check_output([peer, "measure", stamp, proto, *extra], timeout=30, text=True)
            after, peak = stats(child.pid)
            phases = [json.loads(row) for row in result.splitlines()]
            assert len(phases) == (5 if indirect else 6) and phases[-1]["lost"] == 0
            metrics = {}
            if indirect:
                end, rss = stats(client.pid)
                metrics = dict(proxy_cpu_ms=(end-cpu)*1000/os.sysconf("SC_CLK_TCK"), proxy_peak_kib=rss)
            print(json.dumps(dict(**metrics, server=server, transport=proto, run=repeat,
                                  cpu_ms=(after-before)*1000/os.sysconf("SC_CLK_TCK"),
                                  peak_kib=peak, phases=phases)), flush=True)


if __name__ == "__main__":
    order = ["tdnsd", "unbound", "dnsdist", "proxy-tdnsd"]
    for repeat in range(3):
        for proto in ["udp", "tcp"]:
            for name in order[repeat:] + order[:repeat]:
                sample(Path(sys.argv[1]).resolve(), sys.argv[2], name, proto, repeat+1)
