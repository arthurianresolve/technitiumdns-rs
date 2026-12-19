"""Q031. Synchronise address removal with the disposable namespace controller."""
from contextlib import ExitStack
import json
from pathlib import Path
import sys
import time

from interop import address, process
from signed import peer_query, query


def barrier(root, action):
    (root / action).touch()
    deadline = time.monotonic() + 10
    while not (root / (action + ".done")).exists():
        if time.monotonic() > deadline:
            raise TimeoutError(action)
        time.sleep(0.02)


def verify(daemon, peer, root):
    with ExitStack() as stack:
        routes = []
        for ip, preferred in [("127.0.0.1", "192.0.2.77"), ("::1", "2001:db8::77")]:
            server = stack.enter_context(process(peer, "chacha", address(ip), "retry"))
            _, stamp = server.stdout.readline().split()
            for source in (preferred, None):
                target = dict(mode="dnscrypt", stamp=stamp, validate=False)
                if source:
                    target["source"] = source
                config = root / f"view-{len(routes)}.json"
                view = dict(clients="127.0.0.1/32", default=target)
                config.write_text(json.dumps(dict(views=[view])))
                child = stack.enter_context(process(daemon, "--admin-listen", "127.0.0.1:0",
                                                   "--dns-listen", "127.0.0.1:0", "--resolver-config", config))
                assert child.stdout.readline().startswith("admin listening")
                local = ("127.0.0.1", int(child.stdout.readline().split(":")[-1]))
                routes.append((server, local, source, ip))
        expected = {}
        for phase in ("initial", "remove", "restore"):
            if phase != "initial":
                barrier(root, phase)
            for i, (server, local, source, ip) in enumerate(routes):
                name = phase + str(i)
                status, ad, n, data = query(local, "127.0.0.1", name.encode(), True, False, i+1)
                assert not ad
                if phase == "remove" and source:
                    assert status == 2 and n == 0
                else:
                    assert status == 0 and n and bytes([192, 0, 2, 9]) in data
                    for proto in ["udp", "tcp"]:
                        expected.setdefault(server, []).append(peer_query(source or ip, proto, name + ".", 1, False))
        for server, events in expected.items():
            server.stdin.close()
            assert server.wait(timeout=5) == 0
            observed = server.stdout.read().splitlines()
            assert observed == events, (observed, events)
            assert [events[0].replace(events[0].split()[0], "other", 1), *events[1:]] != observed
    print("Q031 passed IPv4/IPv6 preferred and unset, remove and restore")


if __name__ == "__main__":
    verify(sys.argv[1], sys.argv[2], Path(sys.argv[3]))
