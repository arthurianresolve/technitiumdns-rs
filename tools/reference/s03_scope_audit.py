"""Reconcile the six S03 source ranges against a fresh LLVM file export."""

import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess

from compare_policy_lists import require
from compare_resolver_validation import same_record
from verify_s03_matrix import sha


# Inclusive source ranges for the current release. Keep even files with no
# exported branches in a selected range, notably the native TLS setup.
RANGES = {
    'S03-RECURSE': {
        'tdns-engine/src/lib.rs': ((244, 244), (355, 356), (372, 372), (392, 392)),
        'tdnsd/src/dns.rs': ((684, 705),),
    },
    'S03-UDP': {
        'tdns-wire/src/datagram.rs': ((1049, 1062), (1098, 1229)),
        'tdns-engine/src/lib.rs': ((322, 326), (375, 375), (490, 510)),
        'tdns-transport/src/ingress.rs': ((151, 221),),
    },
    'S03-UDP-DEST': {
        'tdns-transport/src/udp_destination.rs': ((1, 244),),
        'tdns-transport/src/ingress.rs': ((179, 179), (222, 229)),
    },
    'S03-EGRESS': {
        'tdns-transport/src/egress.rs': ((165, 319),),
        'tdns-transport/src/dot_pool.rs': ((68, 154),),
        'tdns-transport/src/doh_pool.rs': ((60, 157),),
        'tdns-transport/src/doq_client.rs': ((77, 257),),
        'tdns-resolver/src/lib.rs': ((1842, 1978),),
        'tdnsd/src/dns.rs': ((658, 666),),
        'tdnsd/src/main.rs': ((190, 190), (209, 226), (279, 279), (292, 292), (330, 333)),
    },
    'S03-EARLY': {
        'tdns-transport/src/tls.rs': ((76, 144),),
        'tdns-transport/src/quic.rs': ((85, 130),),
        'tdns-transport/src/doh.rs': ((38, 105), (300, 330)),
        'tdns-transport/src/doh3.rs': ((1, 173),),
        'tdns-transport/src/doq.rs': ((1, 142),),
        'tdns-transport/src/ingress.rs': ((233, 488),),
    },
    'S03-TLS-POLICY': {
        'tdns-transport/src/crypto.rs': ((1, 34),),
        'tdns-transport/src/tls.rs': ((28, 97),),
        'tdns-transport/src/egress.rs': ((58, 151),),
        'tdns-transport/src/doq_client.rs': ((31, 74),),
        'tdns-resolver/src/backend.rs': ((488, 490),),
        'tdns-resolver/src/backend/tls.rs': ((1, 20),),
        'tdnsd/src/forwarding.rs': ((90, 129),),
        'tdnsd/src/dns.rs': ((130, 142),),
        'tdnsd/src/main.rs': ((167, 170), (713, 718)),
    },
}
TRANSPORT = 'crates/tdns-transport/src/'
# Require a disposition for every file with transport branches beyond the
# selected ranges. Proposed owners are review requests, never exclusions.
ADDITIONAL = {
    'doh.rs': 'S03-EARLY',
    'doh3/quinn_adapter.rs': 'S03-EARLY',
    'doh_client.rs': 'S03-EGRESS',
    'dot_pool.rs': 'S03-EGRESS',
    'feed.rs': 'S04-LISTS',
    'ingress.rs': 'S03-EARLY',
    'proxy.rs': 'S03-EARLY',
    'quic.rs': 'S03-EARLY',
}
PATHS = sorted({'crates/' + path for group in RANGES.values() for path in group}
               | {TRANSPORT + path for path in ADDITIONAL})

# A conservative review aid for the pinned Rust text. Preserve every token,
# including both exits in await??. A neighbouring branch never proves a token.
MARKERS = re.compile(
    r'//.*|"(?:[^"\\]|\\.)*"|(?P<propagation>\?)|(?P<selection>\bselect!)'
    r'|(?P<pattern>\bmatches!|\bmatch\b)|(?P<iteration>\bfor\s+\w+\s+in\b)'
    r'|(?P<callback>\.(?:any|all|position|retain|and_then|or_else|then|then_some|is_some_and|is_ok_and)\()'
)


def scopes(path, line):
    return sorted(name for name, group in RANGES.items()
                  if any(a <= line <= b for a, b in group.get(path.removeprefix('crates/'), ())))


def selected_spans(base):
    spans = Counter()
    for site in base['sites']:
        path, line, col = site['path'], site['line'], site['column']
        owners = scopes(path, line)
        require(owners and owners == sorted(site['scopes']), 'S03 range membership changed')
        for slot in site['occurrences']:
            spans[path, line, col, slot['end_line'], slot['end_column']] += 1
        if 'folded' in site:
            spans[path, *site['folded']['branch'][:4]] += 1
    return spans


def reconcile(base, files):
    observed, outside = Counter(), Counter()
    require(sorted(files) == PATHS, 'S03 LLVM file set differs')
    for path, branches in files.items():
        for branch in branches:
            require(len(branch) == 9 and branch[-1] == 4, 'S03 unexpected LLVM branch kind')
            target = observed if scopes(path, branch[0]) else outside
            target[path, *branch[:4]] += 1
    require(observed == selected_spans(base), 'S03 LLVM source range spans differ')
    return outside


def audit(root, base, outside):
    spans = selected_spans(base)
    summaries, markers = {}, {}
    for path in PATHS:
        lines = (root / path).read_text().splitlines()
        for name, ranges in RANGES.items():
            for a, b in ranges.get(path.removeprefix('crates/'), ()):
                require(1 <= a <= b <= len(lines), f'S03 {name} source range exceeds file')
        positions = defaultdict(list)
        for line, text in enumerate(lines, 1):
            if scopes(path, line):
                for match in MARKERS.finditer(text):
                    if match.lastgroup:
                        positions[match.lastgroup].append([line, len(text[:match.start()].encode()) + 1])
        if positions:
            markers[path] = dict(positions)
    for name in RANGES:
        sites = [s for s in base['sites'] if name in s['scopes']]
        summaries[name] = dict(locations=len(sites), slots=sum(len(s['occurrences']) for s in sites),
                               folded=sum('folded' in s for s in sites))
    digest = sha256(json.dumps(sorted(spans.items()), separators=(',', ':')).encode()).hexdigest()
    review = {p: ADDITIONAL[p.removeprefix(TRANSPORT)] for p in outside if p.startswith(TRANSPORT)}
    require(set(review) == {TRANSPORT + p for p in ADDITIONAL}, 'S03 outside transport files differ')
    return dict(schema='technitiumdns-rs.s03-scope-audit.v1', review_status='pending independent review',
                binary_sha256=base['binary_sha256'], llvm_cov_sha256=base['llvm_cov_sha256'],
                collector_sha256=sha(Path(__file__)), selected_spans_sha256=digest,
                source_sha256={p: sha(root / p) for p in PATHS}, memberships=summaries,
                source_review=markers, proposed_transport_owners=review, outside_ranges=outside,
                outside_spans_sha256=sha256(json.dumps(outside, sort_keys=True).encode()).hexdigest())


def validate_audit(root, base, report):
    outside = report['outside_ranges']
    require(set(outside) <= set(PATHS), 'S03 unexpected file outside ranges')
    for path, rows in outside.items():
        lines = (root / path).read_text().splitlines()
        require(rows and rows == sorted(rows) and len({tuple(r[:4]) for r in rows}) == len(rows),
                'S03 duplicate or unordered outside span')
        for line, col, end, stop, count in rows:
            require(all(type(n) is int and n > 0 for n in (line, col, end, stop, count))
                    and (line, col) < (end, stop) and end <= len(lines)
                    and col <= len(lines[line-1].encode()) + 1 and stop <= len(lines[end-1].encode()) + 1
                    and not scopes(path, line), 'S03 outside span overlaps a selected range or exceeds source')
    require(same_record(report, audit(root, base, outside)), 'S03 scope audit differs')


def collect(root, binary, profile, base):
    sysroot = subprocess.check_output(['rustc', '+nightly-2026-11-09', '--print', 'sysroot'], text=True).strip()
    llvm = Path(sysroot) / 'lib/rustlib/x86_64-unknown-linux-gnu/bin/llvm-cov'
    require(sha(binary) == base['binary_sha256'] and sha(llvm) == base['llvm_cov_sha256'],
            'S03 scope audit executable differs')
    # Pass the directory so a newly emitted transport file fails the audit.
    sources = [root / TRANSPORT, *(root / p for p in PATHS if not p.startswith(TRANSPORT))]
    raw = subprocess.run([llvm, 'export', binary, f'-instr-profile={profile}', '--skip-functions',
                          *sources], capture_output=True, check=True)
    require(not raw.stderr, 'S03 LLVM export diagnostic')
    data, = json.loads(raw.stdout)['data']
    files = {str(Path(f['filename']).relative_to(root)): f['branches'] for f in data['files']}
    require(len(files) == len(data['files']), 'S03 duplicate LLVM file')
    outside = defaultdict(list)
    for (path, *span), count in sorted(reconcile(base, files).items()):
        outside[path].append([*span, count])
    result = audit(root, base, dict(outside))
    validate_audit(root, base, result)
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--replay', action='store_true')
    args = parser.parse_args()
    base = json.loads((args.directory / 'map.json').read_bytes())
    result = collect(Path(__file__).resolve().parents[2], args.binary, args.directory / 'inventory.profdata', base)
    path = args.directory / 'scopes.json'
    encoded = json.dumps(result, sort_keys=True, separators=(',', ':')) + '\n'
    if args.replay:
        require(path.read_text() == encoded, 'S03 scope replay differs')
    else:
        path.write_text(encoded)
