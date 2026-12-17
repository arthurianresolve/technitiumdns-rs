"""DC-TRACE-1. Observe exact Rust guards in a disposable copy. No release instrumentation."""
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess as sp
import tempfile
import sys

if not __debug__:
    raise SystemExit("Run without -O so observation checks are active")

ROOT = Path(__file__).resolve().parents[2]
SRC = Path("crates/tdns-dnscrypt/src")
# Case@N names a specific invocation within the case (one-based).
# Each row gives the neutral run followed by one independent toggle per operand.
SITES = [
    ("lib", "prefix", "raw.len() < 124 || &raw[..4] != b\"DNSC\"", "valid short prefix"),
    ("lib", "suite", "!matches!(suite, 1 | 2)", "valid suite"),
    ("lib", "interval", "cert.start >= cert.end || cert.magic == [255; 8]", "valid interval reserved"),
    ("lib", "binding", "m.metadata.id != q.metadata.id || m.queries != q.queries", "answer id question"),
    ("client", "retry", "!response(q, bytes)?.metadata.truncation", "tc answer"),
    ("client", "header", """!(61..MAX).contains(&buf.len())
        || !buf.starts_with(RESPONSE)
        || buf[8..20] != nonce[..12]
        || buf[20..32] == [0; 12]""", "header length magic nonce extension"),
    ("server", "size", "!bundle.len().is_multiple_of(156) || bundle.len() > 156 * 8",
     "valid partial oversize"),
    ("server", "bundle", """cert.magic[..7] == [0; 7]
                || cert.magic == *b"PQResume"
                || cert.end - cert.start > 86_400
                || *public_key(&secret).as_bytes() != cert.key
                || entries.iter().any(|e| {
                    e.cert.magic == cert.magic
                        || e.cert.key == cert.key
                        || (e.cert.suite, e.cert.serial) == (cert.suite, cert.serial)
                })""", "valid zero resume long secret same-magic@2"),
    ("server", "collision", """e.cert.magic == cert.magic
                        || e.cert.key == cert.key
                        || (e.cert.suite, e.cert.serial) == (cert.suite, cert.serial)""",
     "distinct same-magic same-key same-serial"),
    ("server", "active", "!entries.iter().any(|e| e.cert.valid(t))", "valid future"),
    ("server", "retirement", "self.entries.iter().all(|e| e.cert.end >= t)", "retire live"),
    ("server", "select", "e.cert.suite == suite && e.cert.valid(time)", "selected other-suite@2 not-yet"),
    ("server", "admission", "packet.len() < 81 || !entry.cert.valid(time)", "fresh undersized expired"),
    ("server", "replay", "!self.seen.insert(id)", "fresh replay"),
]


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


ADMIN = [
    ("crypt_admin", "role", "operator || reader", "unknown operator reader"),
    ("crypt_admin", "authorization", "duplicate || !recognized", "reader duplicate unknown"),
    ("crypt_admin", "permission", "write && !operator", "denied reader operator"),
]


def instrument(root, src, rules):
    locations = {}
    for module, name, expr, cases in rules:
        path = src / (module + ".rs")
        original = (ROOT / path).read_text()
        assert original.count(expr) == 1, name
        line = original[:original.index(expr)].count("\n") + 1
        op = " && " if " && " in expr else " || "
        parts = re.split(r"\s+" + re.escape(op.strip()) + " ", expr, maxsplit=len(cases.split())-2)
        assert len(parts) + 1 == len(cases.split())
        locations[name] = dict(file=str(path), line=line, operands=parts, operator=op.strip() if len(parts) > 1 else "single")
        # Preserve left-to-right short circuiting. Record only evaluated Booleans.
        wrapped = op.join('dc_trace("' + name + '", ' + str(i) + ', ' + part + ')'
                          for i, part in enumerate(parts))
        file = root / path
        assert file.read_text().count(expr) == 1, name
        file.write_text(file.read_text().replace(expr, 'dc_trace("' + name + '", 99, ' + wrapped + ')'))
    with (root / src / ("lib.rs" if src == SRC else "crypt_admin.rs")).open("a") as out:
        out.write('''
#[cfg(test)]
fn dc_trace(site:&str, index:usize, value:bool)->bool{
    eprintln!("DC-EVENT {site} {index} {}", if value {"T"} else {"F"});
    value
}
''')
    return locations


def analyse(log, sites, rules):
    case, pending, observations = None, {}, {}
    for line in log.splitlines():
        if "DC-CASE " in line:
            assert not pending
            case = line.split("DC-CASE ")[1]
            assert case not in observations
            observations[case] = {}
        elif "DC-EVENT " in line and case:
            site, index, bit = line.split("DC-EVENT ")[1].split()
            path = pending.setdefault(site, "")
            if index != "99":
                assert int(index) == len(path) and bit in ("F", "T")
                pending[site] += bit
                continue
            size = len(sites[site]["operands"])
            neutral = "T" if sites[site]["operator"] == "&&" else "F"
            assert 0 < len(path) <= size and path[:-1] == neutral * (len(path)-1)
            assert bit == path[-1] and (len(path) == size or bit != neutral)
            observations[case].setdefault(site, []).append(path.ljust(size, "-") + "=" + bit)
            del pending[site]
    assert not pending and "1 passed; 0 failed" in log
    for _, site, _, inputs in rules:
        runs = {}
        assert len({ref.split("@")[0] for ref in inputs.split()}) == len(inputs.split())
        for ref in inputs.split():
            case, _, n = ref.partition("@")
            runs[ref] = observations[case][site][int(n or 1)-1]
        baseline, *variants = runs.values()
        neutral, toggle = ("T", "F") if sites[site]["operator"] == "&&" else ("F", "T")
        size = len(variants)
        assert baseline == neutral * size + "=" + neutral, (site, runs)
        for i, path in enumerate(variants):
            assert path == neutral*i + toggle + "-"*(size-i-1) + "=" + toggle, (site, runs)
        sites[site]["cases"] = runs
    return sites


def check_observer():
    # Reject missing, reordered, stale-outcome and incomplete observations.
    trace = """DC-CASE baseline
DC-EVENT test 0 F
DC-EVENT test 1 F
DC-EVENT test 99 F
DC-CASE first
DC-EVENT test 0 T
DC-EVENT test 99 T
DC-CASE second
DC-EVENT test 0 F
DC-EVENT test 1 T
DC-EVENT test 99 T
1 passed; 0 failed"""
    rules = [("control", "test", "a || b", "baseline first second")]

    def read(data):
        return analyse(data, {"test": dict(operator="||", operands=["a", "b"])}, rules)

    assert read(trace)["test"]["cases"]["first"] == "T-=T"
    for old, new in [("DC-EVENT test 1 F", ""), ("test 0 F", "test 1 F"),
                     ("99 F", "99 T"), ("1 passed", "0 passed")]:
        try:
            read(trace.replace(old, new, 1))
        except AssertionError:
            continue
        raise AssertionError("invalid observer control accepted")


def capture(src, rules, package, case, options):
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        for file in ("Cargo.toml", "Cargo.lock"):
            shutil.copy(ROOT / file, root)
        shutil.copytree(ROOT / "crates", root / "crates")
        sites = instrument(root, src, rules)
        profile = ["--release"] if "--release" in sys.argv else []
        result = sp.check_output(["cargo", "test", "--offline", "--locked", *profile, *options,
                                  "-p", package, "--no-run", "--message-format=json"],
                                 cwd=root, text=True)
        binary, = [Path(row["executable"]) for row in map(json.loads, result.splitlines())
                   if row.get("executable") and row["profile"]["test"]]
        args = [binary, "--exact", case, "--nocapture", "--test-threads=1"]
        log = sp.check_output(args, stderr=sp.STDOUT, text=True)
        files = [ROOT / "Cargo.lock", ROOT / "Cargo.toml", ROOT / src.parent / "Cargo.toml",
                 Path(__file__).resolve(), *sorted((ROOT / src).glob("*.*"))]
        events = [line[line.index("DC-"):] for line in log.splitlines() if "DC-" in line]
        return dict(rule="DC-TRACE-1", profile="release" if profile else "test", compiler=sp.check_output(["rustc", "-vV"], text=True),
                    inputs={str(p.relative_to(ROOT)): sha(p) for p in files},
                    executable=sha(binary), events=hashlib.sha256("\n".join(events).encode()).hexdigest(),
                    sites=analyse(log, sites, rules))


if __name__ == "__main__":
    check_observer()
    protocol = capture(SRC, SITES, "tdns-dnscrypt", "tests::dnscrypt_decision_cases", ["--lib"])
    admin = capture(Path("crates/tdnsd/src"), ADMIN, "tdnsd", "crypt_admin::dnscrypt_permission_cases",
                    ["--features", "dnscrypt", "--bin", "tdnsd"])
    reports = dict(protocol=protocol, admin=admin)
    if "--check" in sys.argv:
        stored = json.loads((ROOT / "evidence/dnscrypt/decisions.json").read_text())
        for section in reports:
            for field in ("inputs", "rule", "sites", "events", "profile", "compiler"):
                assert reports[section][field] == stored[section][field], (section, field)
        print("Reproduced both DNSCrypt decision reports")
    else:
        print(json.dumps(reports, indent=2))
