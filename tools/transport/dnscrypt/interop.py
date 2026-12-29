"""Run an independent AdGuard client -> tdnsd -> AdGuard server on loopback."""
import contextlib
import json
import signal
import socket
import subprocess as sp
import sys
import tempfile
import time
from pathlib import Path


def address(ip="127.0.0.1"):
    with socket.socket(socket.AF_INET6 if ip == "::1" else socket.AF_INET) as sock:
        sock.bind((ip, 0))
        if ip == "::1":
            return f"[::1]:{sock.getsockname()[1]}"
        return f"127.0.0.1:{sock.getsockname()[1]}"


@contextlib.contextmanager
def process(*args):
    with sp.Popen(args, stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.PIPE if "--admin-listen" in args else None, text=True) as child:
        try:
            yield child
        finally:
            child.terminate()
            child.wait(timeout=5)


def expect_reload(stderr, prefix):
    # Either reload signal can also emit a four-line admission snapshot.
    for _ in range(9):
        line = stderr.readline()
        if line.startswith(prefix):
            return
        assert line.startswith(("client_admission version=1 ", "resource=connection ",
                                "resource=stream ", "resource=resolver_waiter ")), line
    raise AssertionError(f"missing reload result: {prefix}")


def verify(directory, peer, suite, temp, ipv6=False):
    host = "::1" if ipv6 else "127.0.0.1"
    source = "::1" if ipv6 else "127.0.0.2"
    key = directory / "tdns-dnscrypt-key"
    seed, bundle, config = temp / "seed", temp / "bundle", temp / "resolver.json"
    upstream = address(host)
    with process(peer, suite, upstream) as server:
        stamp = server.stdout.readline().strip()
        assert stamp.startswith("sdns://")
        target = dict(mode="dnscrypt", stamp=stamp, validate=False, source=source)
        config.write_text(json.dumps(dict(views=[dict(clients="::1/128" if ipv6 else "127.0.0.1/32", default=target)])))
        listen = address(host)
        sp.run([key, "init", seed], check=True)
        now = int(time.time())
        sp.run([key, "issue", seed, bundle, "1", str(now-1), str(now+600)], check=True)
        public = sp.check_output([key, "stamp", seed, listen, "2.dnscrypt-cert.example.test"],
                                 text=True).strip()
        with process(directory / "tdnsd", "--admin-listen", "127.0.0.1:0",
                     "--resolver-config", config, "--dnscrypt-listen", listen,
                     "--dnscrypt-stamp", public, "--dnscrypt-bundle", bundle) as daemon:
            assert daemon.stdout.readline().startswith("admin listening")
            assert daemon.stdout.readline().strip() == f"DNSCrypt listening on {listen}"
            def check(serial):
                sp.run([peer, "client", public, str(serial)], timeout=12, check=True)
                for incoming in ("udp", "tcp"):
                    for outgoing in ("udp", "tcp"):
                        expected = f"{outgoing} {serial}.{incoming}.lab.example.com. " + ("[::1]:" if ipv6 else "127.0.0.2:")
                        observed = server.stdout.readline()
                        assert observed.startswith(expected), (observed, expected)

            check(1)
            original = bundle.read_bytes()
            bundle.write_bytes(b"bad")
            daemon.send_signal(signal.SIGUSR2)
            expect_reload(daemon.stderr, "DNSCrypt reload rejected, keeping previous bundle source=signal:")
            # Fresh handshakes must still retrieve serial 1. Both answers are warm.
            sp.run([peer, "client", public, "1"], timeout=12, check=True)
            second = temp / "next"
            sp.run([key, "issue", seed, second, "2", str(now-1), str(now+1200)], check=True)
            bundle.write_bytes(original + second.read_bytes())
            daemon.send_signal(signal.SIGUSR2)
            expect_reload(daemon.stderr, "DNSCrypt bundle reloaded, latest expiry ")
            check(2)
            print(suite, host, "passed")


if __name__ == "__main__":
    for construction in ("chacha", "salsa"):
        with tempfile.TemporaryDirectory() as work:
            verify(Path(sys.argv[1]), sys.argv[2], construction, Path(work))
        with tempfile.TemporaryDirectory() as work:
            verify(Path(sys.argv[1]), sys.argv[2], construction, Path(work), ipv6=True)
