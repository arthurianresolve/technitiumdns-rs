"""Exercise installed DNSCrypt binaries on loopback with disposable identities."""
import contextlib
import json
from pathlib import Path
import socket
import subprocess as sp
import sys
import tempfile
import time

from interop import address


def issue(directory, key, name, addr):
    seed = directory / (name + ".seed")
    bundle = directory / name
    sp.run([key, "init", seed], check=True)
    t = int(time.time())
    sp.run([key, "issue", seed, bundle, "1", str(t - 2), str(t + 3600)], check=True)
    return sp.check_output([key, "stamp", seed, addr, PROVIDER], text=True).strip()


PROVIDER = "2.dnscrypt-cert.example.test"


@contextlib.contextmanager
def run(directory, binary, *args):
    with sp.Popen([binary, *args], cwd=directory, stdin=sp.DEVNULL,
                  stdout=sp.DEVNULL, stderr=sp.DEVNULL) as child:
        try:
            time.sleep(0.35)
            if child.poll() is not None:
                raise RuntimeError(f"{binary} exited on startup")
            yield child
        finally:
            child.terminate()
            child.wait(timeout=4)


def reference(root, server, up, unused):
    if server == "dnsdist":
        path = root / "dd.conf"
        path.write_text(f'''setSecurityPollSuffix("")
setLocal("{unused}")
setACL({{"127.0.0.1/32"}})
addDNSCryptBind("{up}", "{PROVIDER}", "{root}/cert", "{root}/key")
addAction(AllRule(),SpoofAction("192.0.2.9"))
''')
        return run(root, server, "--supervised", "-C", path)
    path = root / "ub.conf"
    path.write_text(f'''server:
    chroot: ""
    username: ""
    directory: "{root}"
    pidfile: ""
    use-syslog: no
    port: {up.split(":")[1]}
    do-ip6: no
    local-zone: "." static
    local-data: "probe.lab.example.com. 60 IN A 192.0.2.9"
dnscrypt:
    dnscrypt-enable: yes
    dnscrypt-port: {up.split(":")[1]}
    dnscrypt-provider: {PROVIDER}.
    dnscrypt-secret-key: "{root}/key"
    dnscrypt-provider-cert: "{root}/cert"
''')
    return run(root, server, "-d", "-c", path)


def proxy_service(root, proxy, local, unused, stamp, tcp):
    (root / "proxy.toml").write_text(f"""listen_addresses = ['{proxy}']
server_names = ['test']
netprobe_timeout = 0
netprobe_address = '{local}'
ignore_system_dns = true
bootstrap_resolvers = ['{unused}']
cache = false
force_tcp = {str(tcp).lower()}
[static.'test']
stamp = '{stamp}'
""")
    return run(root, "dnscrypt-proxy", "-config", root / "proxy.toml")


def verify(bins, server, tcp):
    with tempfile.TemporaryDirectory() as work, contextlib.ExitStack() as stack:
        root = Path(work)
        up, local, proxy, unused = (address() for _ in range(4))
        key = bins / "tdns-dnscrypt-key"
        upstream = issue(root, key, "up", up)
        stamp = issue(root, key, "down", local)
        raw = (root / "up").read_bytes()
        (root / "cert").write_bytes(raw[:124])
        (root / "key").write_bytes(raw[124:])
        stack.enter_context(reference(root, server, up, unused))
        target = dict(mode="dnscrypt", stamp=upstream, validate=False)
        view = dict(clients="127.0.0.1/32", default=target)
        (root / "resolver.json").write_text(json.dumps(dict(views=[view])))
        stack.enter_context(run(root, bins / "tdnsd", "--admin-listen", "127.0.0.1:0",
                                "--resolver-config", "resolver.json", "--dnscrypt-stamp", stamp,
                                "--dnscrypt-bundle", "down", "--dnscrypt-listen", local))
        stack.enter_context(proxy_service(root, proxy, local, unused, stamp, tcp))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(8)
            sock.connect(("127.0.0.1", int(proxy.split(":")[1])))
            query = bytes.fromhex("bb7701000001000000000000")
            query += b"\x05probe\x03lab\x07example\x03com\x00\x00\x01\x00\x01"
            time.sleep(1)
            sock.send(query)
            reply = sock.recv(4096)
            if (reply[:2] != query[:2] or reply[3] & 15 or reply[6:8] != b"\0\1"
                    or bytes.fromhex("0004c0000209") not in reply):
                raise ValueError(f"{server} returned an unexpected answer")
            print(server, "force_tcp", tcp, "verified 192.0.2.9")


if __name__ == "__main__":
    for upstream in ("dnsdist", "unbound"):
        for force_tcp in (False, True):
            verify(Path(sys.argv[1]).resolve(), upstream, force_tcp)
