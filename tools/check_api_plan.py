"""Check the S09 plan offline. This program never sends an HTTP request."""

import argparse
import csv
import hashlib
import re
from collections import Counter
from pathlib import Path

PLAN = Path(__file__).resolve().parents[1] / "technitiumdns-rs"
PREFIX = "Technitium-Rust-"
PIN = "9c16176002f17d88a255180d2668169411dc39e7"
METHODS = {"GetAndPost": ("GET", "POST"), "Post": ("POST",), "Fallback": ()}
ALIASES = {"/api/sso/status", "/api/zones/dnssec/properties/generatePrivateKey"}
UNLISTED = {
    "/api/admin/ldap/get", "/api/admin/ldap/set", "/api/admin/ldap/test",
    "/api/zones/dnssec/properties/activateKskDnsKey",
}
POST_IN_GUIDE = {
    "/api/zones/import", "/api/allowed/import", "/api/blocked/import",
    "/api/apps/config/set", "/api/admin/cluster/initJoin",
}
POST_FORMAT = {
    "/api/zones/create": "form+optional-upload",
    "/api/zones/import": "text-or-multipart",
    "/api/apps/install": "multipart",
    "/api/apps/update": "multipart",
    "/api/settings/restore": "multipart",
    "/api/settings/set": "form-or-json",
}
DOWNLOADS = {
    "/api/dashboard/metrics/text": "prometheus",
    "/api/zones/export": "text", "/api/allowed/export": "text",
    "/api/blocked/export": "text", "/api/logs/download": "text",
    "/api/logs/export": "csv", "/api/settings/backup": "zip",
    "/api/admin/cluster/primary/transferConfig": "zip",
}
CLIENT_VARIANTS = {
    "/api/zones/convert": "/api/zones/convertType",
    "/api/dashboard/stats/deleteAll": "/api/dashboard/stats/delete",
}
SCENARIOS = {
    1: ("zones/convert",),
    2: ("dashboard/stats/deleteAll",),
    3: ("zones/records/get",),
    4: ("settings/get", "settings/set"),
    5: ("zones/records/update",),
    6: ("settings/backup", "settings/restore"),
    7: ("user/login", "user/session/get", "user/logout", "user/changePassword"),
    8: ("apps/install", "apps/update", "apps/config/set", "apps/config/get"),
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def table(name):
    with (PLAN / (PREFIX + name + ".tsv")).open(encoding="utf-8", newline="") as src:
        return list(csv.DictReader(src, delimiter="\t", strict=True))


def contract(method, path):
    if path in ALIASES:
        return "obsolete", "-", "-"
    if path in UNLISTED:
        return "unlisted", "-", "-"
    if method == "GET" and path in POST_IN_GUIDE:
        return "post-only-in-guide", "-", "-"
    request = "query" if method == "GET" else POST_FORMAT.get(path, "form")
    return "documented", request, DOWNLOADS.get(path, "json")


def case_id(method, path):
    return "S09-" + method + "-" + path[5:].replace("/", "-")


def scenario(path):
    return next((f"S09-API-{i:03}" for i, paths in SCENARIOS.items()
                 if path[5:] in paths), "-")


def check_matrix(routes):
    expected = {(method, r["route"]): r["source_line"] for r in routes
                for method in METHODS[r["registration"]]}
    fallback = [r["route"] for r in routes if r["registration"] == "Fallback"]
    require(len(routes) == 146 and len(expected) == 287 and fallback == ["/api/{*path}"],
            "Review the route inventory and fallback")
    docs, clients, seen, ids = {}, {}, set(), set()
    rows = table("API-Contracts")
    for row in rows:
        require(None not in row and all(row.values()), "Missing or extra TSV fields")
        key = method, path = row["method"], row["path"]
        require(key not in seen and expected.get(key) == row["source_line"],
                f"Duplicate, unknown or displaced registration {key}")
        seen.add(key)
        cid = row["case_id"]
        require(cid == case_id(*key) and cid not in ids, f"Bad case ID {cid}")
        ids.add(cid)
        detail = row["guide"], row["request"], row["success"]
        require(detail == contract(*key), f"Review guide classification for {key}")
        line = row["guide_line"]
        require(line == "-" if path in UNLISTED else line.isdigit() and int(line) > 0,
                f"Bad guide line for {key}")
        require(docs.setdefault(path, line) == line, f"Inconsistent guide lines for {path}")
        require(row["scenario"] == scenario(path) and row["runtime"] == "unverified",
                f"Review scenario or unsupported runtime claim for {key}")
        witness, source = row["client_path"], row["client_source"]
        if method == "POST" and path in CLIENT_VARIANTS:
            require(witness == CLIENT_VARIANTS[path], f"Missing client discrepancy for {key}")
        if witness == "-":
            require(source == "-", f"Unexpected client location for {key}")
            continue
        require(method == "POST" and witness == CLIENT_VARIANTS.get(path, path)
                and witness not in clients and re.fullmatch(r"src/(?:api/\w+|client)\.rs#L[1-9]\d*", source),
                f"Invalid client mapping for {key}")
        clients[witness] = source
    require(seen == set(expected), f"Missing pairs {sorted(set(expected) - seen)}")
    require(len(clients) == 64 and len(set(clients.values())) == 64,
            "Review the 64 client source locations")
    require(len(set(docs.values()) - {"-"}) == 141, "Review guide locations")
    checks = (PLAN / (PREFIX + "API-Checks.md")).read_text(encoding="utf-8")
    headings = Counter(re.findall(r"^### (S09-API-\d+) ", checks, re.M))
    questions = table("Behaviour-Questions")
    for i in SCENARIOS:
        sid, qid = f"S09-API-{i:03}", f"Q{12+i:03}"
        linked = [(q["gate"], q["case_ids"]) for q in questions if q["id"] == qid]
        require(headings[sid] == 1 and linked == [("S09", sid)]
                and any(r["scenario"] == sid for r in rows), f"Broken trace {qid} to {sid}")
    return docs, clients


def check_server(root, routes, docs):
    # Check bytes, including parameter-only changes and unrecognised routing syntax.
    files = {r["path"]: r for r in table("File-Audit")
             if r["repository"] == "TechnitiumSoftware/DnsServer"
             and re.fullmatch(r"APIDOCS\.md|DnsServerCore/(?:Dns)?WebService\w*\.cs", r["path"])}
    actual = {"APIDOCS.md"} | {p.relative_to(root).as_posix()
                               for p in (root / "DnsServerCore").glob("*WebService*.cs")
                               if re.fullmatch(r"(?:Dns)?WebService\w*\.cs", p.name)}
    require({"APIDOCS.md", "DnsServerCore/DnsWebService.cs"} <= files.keys(),
            "Missing baseline in file audit")
    changed = sorted(actual ^ files.keys())
    for name in sorted(actual & files.keys()):
        data = (root / name).read_bytes()
        blob = hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()
        if files[name]["commit"] != PIN or files[name]["git_blob_sha"] != blob:
            changed.append(name)
    require(not changed, f"Upstream drift or checkout differences in {', '.join(changed)}")
    core = (root / "DnsServerCore/DnsWebService.cs").read_text(encoding="utf-8-sig")
    pattern = re.compile(r'^\s*_webService\.Map(GetAndPost|Post|Fallback)\("(/api/[^"]+)",\s*(.*)$')
    registered = [(str(n), *match.groups()) for n, line in enumerate(core.splitlines(), 1)
                  if (match := pattern.match(line))]
    require(registered == [(r["source_line"], r["registration"], r["route"],
                            r["registration_handler"]) for r in routes],
            "Registration or handler differs from inventory")
    guide = (root / "APIDOCS.md").read_text(encoding="utf-8-sig").splitlines()
    primary = {}
    for n, line in enumerate(guide, 1):
        if n > 1 and guide[n-2].startswith("URL"):
            match = re.search(r"https?://[^/\s]+(/api/[\w/-]+)", line)
            require(match and match[1] not in primary, f"Review guide line {n}")
            primary[match[1]] = str(n)
    require(primary == {p: n for p, n in docs.items() if p not in ALIASES | UNLISTED},
            "Guide paths or line numbers differ from matrix")
    for path in ALIASES:
        n = int(docs[path])
        require(n <= len(guide) and guide[n-1].strip("`\\") == path
                and any(s.startswith("OBSOLETE PATH") for s in guide[n-3:n-1]),
                f"Review alias {path}")
    print(f"Checked {len(files)} upstream files, {len(registered)} registrations and {len(primary)} primary URLs.")


def check_client(root, clients):
    """Match literal paths to their first source location without compiling the crate."""
    src = root / "src"
    found = {}
    for file in [src / "client.rs", *sorted((src / "api").rglob("*.rs"))]:
        for n, line in enumerate(file.read_text(encoding="utf-8").splitlines(), 1):
            for path in re.findall(r'"(/api/[\w/-]+)"', line):
                found.setdefault(path, f"{file.relative_to(root).as_posix()}#L{n}")
    changed = sorted(p for p in set(found) | set(clients) if found.get(p) != clients.get(p))
    require(not changed, f"Review client literals or source lines for {', '.join(changed)}")
    print(f"Checked {len(found)} distinct client path literals.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", type=Path, help="Local DnsServer source root with original bytes")
    parser.add_argument("--client", type=Path, help="Local technitium 0.4.0 crate source root")
    args = parser.parse_args()
    try:
        routes = table("API-Route-Inventory")
        docs, clients = check_matrix(routes)
        if args.server:
            check_server(args.server, routes, docs)
        if args.client:
            check_client(args.client, clients)
    except (OSError, ValueError, KeyError, csv.Error) as error:
        parser.exit(1, f"API plan check failed: {error}\n")
    print("Plan consistent: 287 pairs, one fallback, 62 matching client paths, two variants, eight scenarios.")
    if not args.client:
        print("Client source comparison skipped. Supply --client to check literals.")
    if not args.server:
        print("Upstream comparison skipped. Supply --server to check drift.")


if __name__ == "__main__":
    main()
