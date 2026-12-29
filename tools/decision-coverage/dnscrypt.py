"""DC-TRACE-2. Observe exact Rust guards in a disposable copy. No release instrumentation."""
import hashlib
import json
import os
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
VENDORED = ("hickory-proto", "hickory-net", "hickory-resolver")
S05_FIXTURES = tuple(sorted(set(re.findall(
    r'include_str!\(\s*"\.\./\.\./\.\./evidence/s05/([^"]+)"\s*\)',
    (ROOT / "crates/tdnsd/src/dns.rs").read_text(),
))))
if not S05_FIXTURES or any(
    Path(name).name != name or not name.endswith(".json")
    or not (ROOT / "evidence/s05" / name).is_file()
    for name in S05_FIXTURES
):
    raise SystemExit("DNSCrypt decision copy found an invalid tdnsd S05 fixture")
# Case@N names a specific invocation within the case (one-based).
# Each row gives the neutral run followed by one independent toggle per operand.
SITES = [
    ("client", "default-source", 'if v4 {',
     "default6 default4"),
    ("client", "socket", 'if addr.is_ipv4() {',
     "default6 default4"),
    ("lib", "valid-period", '(self.start..=self.end).contains(&t)',
     "not-yet selected"),
    ("server", "pad-byte", 'b != 0',
     "legacy fill"),
    ("server", "cache-insert", 'self.keys.insert(peer, shared).is_none()',
     "tcp udp"),
    ("server", "key-cap", 'self.order.len() > SHARED_KEY_CAPACITY',
     "under-limit key-limit"),
    ("server", "nonce-cap", 'self.recent.len() > REPLAY_NONCE_CAPACITY',
     "under-limit nonce-limit"),
    ("server", "retain", 'e.cert.key == peer.0 && e.cert.suite == peer.2',
     "keep remove-key remove-suite"),
    ("server", "budget", 'if tcp {',
     "udp tcp"),
    ("client", "send-tcp", '        if tcp {',
     "discover stream"),
    ("client", "padding-mode", 'let len = if tcp {',
     "normal-query large-query"),
    ("client", "transport-mode", 'let buf = if tcp {',
     "normal-query large-query"),
    ("client", "completion", 'complete(q, &bytes)?',
     "retry-query normal-query"),
    ("client", "stream-size", '!(12..=MAX).contains(&len)',
     "stream short-stream"),
    ("client", "udp-size", 'n > MAX',
     "discover oversized-udp"),
    ("client", "discovery-status", 'reply.metadata.truncation || reply.metadata.response_code != ResponseCode::NoError',
     "discover tc-discovery rcode"),
    ("client", "rr", 'r.name == q.queries[0].name && r.dns_class == DNSClass::IN',
     "discover owner class"),
    ("client", "valid", 'c.valid(time)',
     "stale-cert discover"),
    ("client", "refresh-valid", 's.cert.valid(time)',
     "expired-session warm"),
    ("client", "refresh-time", 'Instant::now() < s.refresh',
     "refresh warm"),
    ("client", "previous-valid", 'old.cert.valid(time)',
     "expired-session rollback"),
    ("client", "older", '(c.suite, c.serial) < (old.cert.suite, old.cert.serial)',
     "refresh rollback"),
    ("client", "outbound", """plain.len() + 69 > MAX
            || q.queries.len() != 1
            || q.metadata.message_type != MessageType::Query""",
     "normal-query too-large missing-query qr"),
    ("client", "skip-udp", '!tcp && plain.len() + 69 > 1232',
     "large-query large-query-again@2 normal-query"),
    ("stamp", "endpoint", """address.port() == 0
            || address.ip().is_unspecified()
            || address.ip().is_multicast()
            || name.len() > 253
            || !name.starts_with("2.")
            || !name.split('.').all(|s| {
                !s.is_empty()
                    && !s.starts_with('-')
                    && !s.ends_with('-')
                    && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })""",
     "stamp port unspecified multicast long-name version empty-label"),
    ("stamp", "label", """!s.is_empty()
                    && !s.starts_with('-')
                    && !s.ends_with('-')
                    && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')""",
     "stamp@2 empty-label@2 leading@2 trailing@2 underscore@2"),
    ("stamp", "character", "b.is_ascii_alphanumeric() || b == b'-'",
     "underscore@3 encoded@2 stamp@3"),
    ("stamp", "weak", 'provider.is_weak()',
     "stamp weak"),
    ("stamp", "stamp-limit", 's.len() > 512',
     "encoded stamp-size"),
    ("stamp", "stamp-prefix", 'raw.len() < 9 || raw[0] != 1',
     "encoded stamp-short stamp-id"),
    ("stamp", "stamp-tail", '!input.is_empty()',
     "encoded suffix"),
    ("lib", "tail", '!decoder.is_empty()',
     "message extra"),
    ("lib", "message", """m.metadata.message_type != kind
        || m.metadata.op_code != OpCode::Query
        || m.queries.len() != 1""",
     "message type opcode count"),
    ("lib", "curve", 'key == [0; 32] || point.to_montgomery().to_bytes() != key || !point.is_torsion_free()',
     "public null-key alias torsion"),
    ("lib", "seal", 'len <= plain.len() || len > MAX',
     "seal tight excess"),
    ("lib", "pad", 'buf[i] != 128 || i < 12',
     "pad bad-pad early"),
    ("client", "source", 'ip.is_ipv4() != v4 || budget.is_zero()',
     "route family zero-budget"),
    ("server", "duration", 'end.saturating_sub(start) > 86_400',
     "day day-plus"),
    ("server", "legacy", """head[4..12] != [0, 1, 0, 0, 0, 0, 0, 1]
            || !head[12..].eq_ignore_ascii_case(&question[12..])
            || pad.len() < 15
            || pad[..9] != [0; 9]
            || pad[9..11] != ((pad.len() - 11) as u16).to_be_bytes()
            || pad[11..13] != [0, 12]
            || pad[13..15] != ((pad.len() - 15) as u16).to_be_bytes()
            || pad[15..].iter().any(|&b| b != 0)""",
     "legacy counts name small root rdlen option optlen fill"),
    ("server", "provider", """query.queries[0] != self.stamp.question()
            || !query.answers.is_empty()
            || !query.authorities.is_empty()""",
     "provider wrong-provider answers authorities"),
    ("server", "availability", 'm.answers.is_empty()',
     "provider past"),
    ("server", "wire-limit", '!(12..=MAX).contains(&packet.len())',
     "provider tiny"),
    ("server", "truncate", 'bytes.len() >= limit',
     "udp overflow"),
    ("lib", "prefix", 'raw.len() < 124 || &raw[..4] != b"DNSC"',
     "valid short prefix"),
    ("lib", "suite", '!matches!(suite, 1 | 2)',
     "valid suite"),
    ("lib", "interval", 'cert.start >= cert.end || cert.magic == [255; 8]',
     "valid interval reserved"),
    ("lib", "binding", 'm.metadata.id != q.metadata.id || m.queries != q.queries',
     "answer id question"),
    ("client", "retry", '!response(q, bytes)?.metadata.truncation',
     "tc answer"),
    ("client", "header", """!(61..MAX).contains(&buf.len())
        || !buf.starts_with(RESPONSE)
        || buf[8..20] != nonce[..12]
        || buf[20..32] == [0; 12]""",
     "header length magic nonce extension"),
    ("server", "size", '!bundle.len().is_multiple_of(156) || bundle.len() > 156 * 8',
     "valid partial oversize"),
    ("server", "bundle", """cert.magic[..7] == [0; 7]
                || cert.magic == *b"PQResume"
                || cert.end - cert.start > 86_400
                || *public_key(&secret).as_bytes() != cert.key
                || entries.iter().any(|e| {
                    e.cert.magic == cert.magic
                        || e.cert.key == cert.key
                        || (e.cert.suite, e.cert.serial) == (cert.suite, cert.serial)
                })""",
     "valid zero resume long secret same-magic@2"),
    ("server", "collision", """e.cert.magic == cert.magic
                        || e.cert.key == cert.key
                        || (e.cert.suite, e.cert.serial) == (cert.suite, cert.serial)""",
     "distinct same-magic same-key same-serial"),
    ("server", "active", '!entries.iter().any(|e| e.cert.valid(t))',
     "valid future"),
    ("server", "retirement", 'self.entries.iter().all(|e| e.cert.end >= t)',
     "retire live"),
    ("server", "select", 'e.cert.suite == suite && e.cert.valid(time)',
     "selected other-suite@2 not-yet"),
    ("server", "admission", 'packet.len() < 81 || !entry.cert.valid(time)',
     "fresh undersized expired"),
    ("server", "replay", '!self.seen.insert(id)',
     "fresh replay"),
]


ADMIN = [
    ("crypt_admin", "namespace", '!path.starts_with("/dnscrypt")',
     "ok health"),
    ("crypt_admin", "host-header", 'h.name.eq_ignore_ascii_case("host")',
     "ok@2 other"),
    ("crypt_admin", "auth-header", 'h.name.eq_ignore_ascii_case("authorization")',
     "reader operator@2"),
    ("crypt_admin", "operator-token", 'bool::from(self.tokens[65..129].ct_eq(value))',
     "reader operator"),
    ("crypt_admin", "reader-token", 'bool::from(self.tokens[..64].ct_eq(value))',
     "operator reader"),
    ("crypt_admin", "duplicates", 'auth.next().is_some()',
     "reader duplicate"),
    ("crypt_admin", "dispatch", '        if write {',
     "reader operator"),
    ("crypt_admin", "metadata", '!meta.is_file() || meta.permissions().mode() & 0o077 != 0 || meta.len() != 130',
     "private not-file mode size"),
    ("crypt_admin", "tokens", """tokens[64] != b'\\n'
            || tokens[129] != b'\\n'
            || tokens[..64] == tokens[65..129]
            || !tokens[..64]
                .iter()
                .chain(&tokens[65..129])
                .all(u8::is_ascii_hexdigit)""",
     "private first-lf second-lf same hex"),
    ("crypt_admin", "request", """n != bytes.len()
            || hosts.next().map(|h| h.value) != Some(host.as_bytes())
            || hosts.next().is_some()
            || request.headers.iter().any(|h| {
                h.name.eq_ignore_ascii_case("transfer-encoding")
                    || (h.name.eq_ignore_ascii_case("content-length") && h.value != b"0")
                    || (h.name.eq_ignore_ascii_case("origin")
                        && h.value != format!("http://{local}").as_bytes())
            })""",
     "ok body host hosts te"),
    ("crypt_admin", "headers", """h.name.eq_ignore_ascii_case("transfer-encoding")
                    || (h.name.eq_ignore_ascii_case("content-length") && h.value != b"0")
                    || (h.name.eq_ignore_ascii_case("origin")
                        && h.value != format!("http://{local}").as_bytes())""",
     "other@2 te@2 cl@2 origin@2"),
    ("crypt_admin", "cl", 'h.name.eq_ignore_ascii_case("content-length") && h.value != b"0"',
     "cl@2 other@2 ok@2"),
    ("crypt_admin", "origin", """h.name.eq_ignore_ascii_case("origin")
                        && h.value != format!("http://{local}").as_bytes()""",
     "origin@2 other@2 local@2"),
    ("crypt_admin", "write-queue", 'self.channel.try_send(Command::Reload(send)).is_err()',
     "operator reload-busy"),
    ("crypt_admin", "read-queue", 'self.channel.try_send(Command::Status(send)).is_err()',
     "reader status-busy"),
    ("crypt_admin", "role", 'operator || reader',
     "unknown operator reader"),
    ("crypt_admin", "authorization", 'duplicate || !recognized',
     "reader duplicate unknown"),
    ("crypt_admin", "permission", 'write && !operator',
     "denied reader operator"),
]


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def instrument(root, src, rules):
    locations = {}
    for module, name, expr, cases in sorted(rules, key=lambda rule: -len(rule[2])):
        path = src / (module + ".rs")
        original = (ROOT / path).read_text()
        assert original.count(expr) == 1, name
        line = original[:original.index(expr)].count("\n") + 1
        context = expr
        if expr.endswith(" {"):
            expr = expr.split("if ")[-1][:-2]
        conjunctions = {"label", "rr", "retain", "select", "skip-udp", "cl", "origin", "permission"}
        op = " && " if name in conjunctions else " || "
        parts = re.split(r"\s+" + re.escape(op.strip()) + " ", expr, maxsplit=len(cases.split())-2)
        assert len(parts) + 1 == len(cases.split())
        symbol = re.findall(r"\bfn (\w+)\(", original[:original.index(context)])[-1]
        locations[name] = dict(file=str(path), line=line, symbol=symbol, operands=parts,
                               operator=op.strip() if len(parts)>1 else "single")
        # Preserve left-to-right short circuiting. Record only evaluated Booleans.
        probes = []
        for i, part in enumerate(parts):
            if name == "headers" and part.startswith("("):
                part = part[1:-1]
            probes.append(f'dc_trace("{name}", {i}, {part})')
        wrapped = op.join(probes)
        file = root / path
        assert file.read_text().count(context) == 1, name
        replacement = context.replace(expr, f'dc_trace("{name}", 99, {wrapped})')
        file.write_text(file.read_text().replace(context, replacement))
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
        assert len({ref.split("@")[0] for ref in inputs.split()}) == len(inputs.split()), site
        for ref in inputs.split():
            case, _, n = ref.partition("@")
            values = observations[case].get(site, [])
            assert len(values) >= int(n or 1), (ref, site, values)
            runs[ref] = values[int(n or 1)-1]
        baseline, *variants = runs.values()
        neutral, toggle = ("T", "F") if sites[site]["operator"] == "&&" else ("F", "T")
        size = len(variants)
        assert baseline == neutral * size + "=" + neutral, (site, runs)
        for i, path in enumerate(variants):
            assert path == neutral*i + toggle + "-"*(size-i-1) + "=" + toggle, (site, runs)
        sites[site]["cases"] = runs
        # A skipped operand is never silently completed. Some all-observed
        # subexpressions belong to larger decisions and need mapping review.
        sites[site]["requires_skip_proof"] = [i+1 for i, path in enumerate(variants) if "-" in path]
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


def vendored_inputs():
    files = []
    for package in VENDORED:
        folder = ROOT / "vendor" / package
        manifest = folder / "Cargo.toml"
        if not manifest.is_file():
            raise SystemExit(f"DNSCrypt decision copy lacks vendored manifest: {manifest}")
        files.append(manifest)
        # Match the disposable source copy, which excludes Cargo build output.
        files.extend(sorted(path for path in folder.rglob("*.rs")
                            if "target" not in path.relative_to(folder).parts))
    return files


def workspace_inputs():
    files = [ROOT / "Cargo.lock", ROOT / "Cargo.toml"]
    files.extend(sorted((ROOT / "crates").glob("*/Cargo.toml")))
    files.extend(sorted((ROOT / "crates").glob("*/src/**/*.*")))
    files.extend(ROOT / "evidence/s05" / name for name in S05_FIXTURES)
    files.extend(vendored_inputs())
    manifest = {str(path.relative_to(ROOT)): sha(path) for path in files}
    return hashlib.sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest()


def source_inputs(src):
    supplement = Path(__file__).with_name(
        "dnscrypt_cases.rs" if src == SRC else "dnscrypt_admin.rs"
    )
    files = [ROOT / "Cargo.lock", ROOT / "Cargo.toml", Path(__file__).resolve(), supplement]
    files.extend(vendored_inputs())
    if src == SRC:
        files.extend(Path(__file__).with_name(name) for name in
                     ("dnscrypt_client.rs", "dnscrypt_server.rs"))
        files.append(ROOT / "crates/tdns-dnscrypt/Cargo.toml")
        files.extend(sorted((ROOT / src).glob("*.rs")))
    else:
        files.extend(ROOT / "crates" / name / "Cargo.toml" for name in
                     ("tdns-dnscrypt", "tdns-transport", "tdnsd"))
        files.extend(sorted((ROOT / src).glob("crypt_admin.*")))
        files.extend(ROOT / src / name for name in ("dns.rs", "main.rs"))
        files.extend(sorted((ROOT / "crates/tdns-dnscrypt/src").glob("*.rs")))
        files.extend(ROOT / "crates/tdns-transport/src" / name for name in
                     ("lib.rs", "ingress.rs"))
    manifest = {str(path.relative_to(ROOT)): sha(path) for path in files}
    return hashlib.sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest()


def check_freshness():
    stored = json.loads((ROOT / "evidence/dnscrypt/decisions.json").read_text())
    sections = {"protocol": SRC, "admin": Path("crates/tdnsd/src")}
    assert stored.keys() == sections.keys()
    stale = []
    for section, src in sections.items():
        current = source_inputs(src)
        recorded = stored[section]["inputs"]
        if current != recorded:
            stale.append(section)
            print(f"Stale DNSCrypt {section} input digest: recorded {recorded}, current {current}",
                  file=sys.stderr)
    if stale:
        raise SystemExit("Refresh the decision record with a full release-profile capture and "
                         "an independent --check replay before merging changed source inputs")
    print("DNSCrypt decision-relevant source inputs are current")


def capture(src, rules, package, case, options, trace=True):
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        for file in ("Cargo.toml", "Cargo.lock"):
            shutil.copy(ROOT / file, root)
        shutil.copytree(ROOT / "crates", root / "crates")
        for vendored_package in VENDORED:
            shutil.copytree(ROOT / "vendor" / vendored_package, root / "vendor" / vendored_package,
                            ignore=shutil.ignore_patterns("target", "__pycache__"))
        fixtures = root / "evidence/s05"
        fixtures.mkdir(parents=True)
        for name in S05_FIXTURES:
            shutil.copy(ROOT / "evidence/s05" / name, fixtures / name)
        supplement = Path(__file__).with_name("dnscrypt_cases.rs")
        client = Path(__file__).with_name("dnscrypt_client.rs")
        server = Path(__file__).with_name("dnscrypt_server.rs")
        if src == SRC:
            with (root / src / "server.rs").open("a") as out:
                out.write(server.read_text())
            with (root / src / "client.rs").open("a") as out:
                out.write(client.read_text())
            test = root / src / "tests.rs"
            test.write_text(test.read_text().replace("fn dnscrypt_decision_cases() {",
                "fn dnscrypt_decision_cases() {\n    extension_cases();") + supplement.read_text())
        else:
            supplement = Path(__file__).with_name("dnscrypt_admin.rs")
            test = root / src / "crypt_admin.rs"
            test.write_text(test.read_text().replace("async fn dnscrypt_permission_cases() {",
                "async fn dnscrypt_permission_cases() {\n    admin_extension_cases().await;") + supplement.read_text())
        sites = instrument(root, src, rules) if trace else {}
        profile = ["--release"] if "--release" in sys.argv else []
        result = sp.check_output(["cargo", "test", "--offline", "--locked", *profile, *options,
                                  "-p", package, "--no-run", "--message-format=json-render-diagnostics"],
                                 cwd=root, text=True)
        binary, = [Path(row["executable"]) for row in map(json.loads, result.splitlines())
                   if row.get("executable") and row["profile"]["test"]]
        args = [binary, "--exact", case, "--nocapture", "--test-threads=1"]
        run = sp.run(args, cwd=root, timeout=30, stdout=sp.PIPE, stderr=sp.STDOUT, text=True)
        log = run.stdout
        if run.returncode:
            sys.exit(log[-1200:])
        if not trace:
            assert "1 passed; 0 failed" in log and "DC-EVENT " not in log
            return sha(binary)
        events = [line[line.index("DC-"):] for line in log.splitlines() if "DC-" in line]
        return dict(rule="DC-TRACE-2", profile="release" if profile else "test",
                    compiler=sp.check_output(["rustc", "-vV"], text=True),
                    inputs=source_inputs(src), workspace=workspace_inputs(),
                    executable=sha(binary), events=hashlib.sha256("\n".join(events).encode()).hexdigest(),
                    sites=analyse(log, sites, rules))


if __name__ == "__main__":
    if "--freshness" in sys.argv:
        check_freshness()
        sys.exit(0)
    check_observer()
    reports = {}
    with tempfile.TemporaryDirectory() as target:
        # Reuse dependency builds while each source and test binary remains disposable.
        os.environ["CARGO_TARGET_DIR"] = target
        for section, args in [
            ("protocol", (SRC, SITES, "tdns-dnscrypt", "tests::dnscrypt_decision_cases", ["--lib"])),
            ("admin", (Path("crates/tdnsd/src"), ADMIN, "tdnsd", "crypt_admin::dnscrypt_permission_cases",
                       ["--features", "dnscrypt", "--bin", "tdnsd"])),
        ]:
            plain = capture(*args, trace=False)
            reports[section] = capture(*args)
            reports[section]["plain_executable"] = plain
            assert plain != reports[section]["executable"]
    if "--check" in sys.argv:
        stored = json.loads((ROOT / "evidence/dnscrypt/decisions.json").read_text())
        assert stored.keys() == reports.keys()
        for section in reports:
            for field in ("inputs", "rule", "sites", "events", "profile", "compiler"):
                assert reports[section][field] == stored[section][field], (section, field)
        print("Reproduced both DNSCrypt decision reports")
    else:
        print(json.dumps(reports, indent=2))
