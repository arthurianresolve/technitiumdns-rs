"""Negative controls for the DNSCrypt decision input boundary."""

import importlib.util
from pathlib import Path
import shutil
import tempfile


def main():
    script = Path(__file__).with_name("dnscrypt.py")
    spec = importlib.util.spec_from_file_location("dnscrypt_decisions", script)
    collector = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(collector)
    admin = Path("crates/tdnsd/src")

    # Match the actual guard expressions before compiling either release binary.
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        for src, rules in ((collector.SRC, collector.SITES), (admin, collector.ADMIN)):
            (root / src).mkdir(parents=True)
            for module in {rule[0] for rule in rules}:
                path = src / (module + ".rs")
                shutil.copyfile(collector.ROOT / path, root / path)
            collector.instrument(root, src, rules)

    def digests():
        return (
            collector.source_inputs(collector.SRC),
            collector.source_inputs(admin),
            collector.workspace_inputs(),
        )

    original = collector.sha
    baseline = digests()
    target = collector.ROOT / 'vendor/hickory-net/target'
    target.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='decision-boundary.', dir=target) as work:
        (Path(work) / 'generated.rs').write_text('// synthetic build output\n')
        if digests() != baseline:
            raise SystemExit('DNSCrypt source-input boundary included a build artifact')

    def changed(path):
        target = collector.ROOT / path
        collector.sha = lambda candidate: "0" * 64 if candidate == target else original(candidate)
        try:
            return digests()
        finally:
            collector.sha = original

    resolver = changed("crates/tdns-resolver/src/pool.rs")
    protocol = changed("crates/tdns-dnscrypt/src/server.rs")
    management = changed("crates/tdnsd/src/crypt_admin.rs")
    lockfile = changed("Cargo.lock")
    fixture = changed(f"evidence/s05/{collector.S05_FIXTURES[0]}")
    vendor_proto = changed("vendor/hickory-proto/src/dnssec/algorithm.rs")
    vendor_net = changed("vendor/hickory-net/src/dnssec/mod.rs")
    vendor_resolver = changed("vendor/hickory-resolver/src/resolver.rs")
    if not (
        resolver[:2] == baseline[:2] and resolver[2] != baseline[2]
        and all(a != b for a, b in zip(protocol, baseline))
        and management[0] == baseline[0]
        and management[1] != baseline[1] and management[2] != baseline[2]
        and all(a != b for a, b in zip(lockfile, baseline))
        and fixture[:2] == baseline[:2] and fixture[2] != baseline[2]
        and all(a != b for a, b in zip(vendor_proto, baseline))
        and all(a != b for a, b in zip(vendor_net, baseline))
        and all(a != b for a, b in zip(vendor_resolver, baseline))
    ):
        raise SystemExit("DNSCrypt source-input boundary control failed")
    print("DNSCrypt source-input boundary controls passed")


if __name__ == "__main__":
    main()
