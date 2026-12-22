#!/usr/bin/env python3
"""Expand the pinned S03 daemon release branch map into source-range candidates."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess


ROOT = Path(__file__).resolve().parents[2]
RELEASE = ROOT / 'evidence/s03/release-instrumentation-a7dd593.json'
FUNCTION = re.compile(r'\b(?:async\s+)?fn\s+([A-Za-z_][A-Za-z_0-9]*)')

# Source ranges are inclusive. These are reviewed responsibility boundaries,
# not a completed condition-occurrence inventory or a coverage denominator.
SCOPES = {
    'S03-RECURSE': {
        'tdns-engine/src/lib.rs': ((244, 244), (355, 356), (372, 372), (392, 392)),
        'tdnsd/src/dns.rs': ((681, 702),),
    },
    'S03-UDP': {
        'tdns-wire/src/datagram.rs': ((1049, 1062), (1098, 1229)),
        'tdns-engine/src/lib.rs': ((323, 326), (375, 375), (490, 510)),
        'tdns-transport/src/ingress.rs': ((151, 222),),
    },
    'S03-UDP-DEST': {
        'tdns-transport/src/udp_destination.rs': ((1, 245),),
        'tdns-transport/src/ingress.rs': ((179, 179), (223, 232)),
    },
    'S03-EGRESS': {
        'tdns-transport/src/egress.rs': ((165, 320),),
        'tdns-transport/src/dot_pool.rs': ((70, 160),),
        'tdns-transport/src/doh_pool.rs': ((60, 165),),
        'tdns-resolver/src/lib.rs': ((1834, 1900),),
        'tdnsd/src/dns.rs': ((655, 663),),
        'tdnsd/src/main.rs': ((206, 223), (276, 276), (324, 327)),
    },
    'S03-EARLY': {
        'tdns-transport/src/tls.rs': ((76, 153),),
        'tdns-transport/src/quic.rs': ((85, 130),),
        'tdns-transport/src/doh.rs': ((38, 105), (300, 330)),
        'tdns-transport/src/doh3.rs': ((1, 210),),
        'tdns-transport/src/doq.rs': ((1, 150),),
        'tdns-transport/src/ingress.rs': ((233, 493),),
    },
    'S03-TLS-POLICY': {
        'tdns-transport/src/crypto.rs': ((1, 40),),
        'tdns-transport/src/tls.rs': ((28, 97),),
        'tdns-transport/src/egress.rs': ((58, 151),),
        'tdns-transport/src/doq_client.rs': ((27, 62),),
        'tdns-resolver/src/backend.rs': ((488, 490),),
        'tdns-resolver/src/backend/tls.rs': ((1, 40),),
        'tdnsd/src/forwarding.rs': ((90, 121),),
        'tdnsd/src/dns.rs': ((130, 141),),
        'tdnsd/src/main.rs': ((165, 168), (706, 711)),
    },
}
SOURCE_ONLY = {
    'S03-TLS-POLICY': (
        ('tdns-resolver/src/backend.rs', 488, 'TLS route-mode predicate'),
        ('tdns-resolver/src/backend.rs', 490, 'TLS configuration Result propagation'),
    ),
}
EXPECTED_COUNTS = {
    'S03-RECURSE': 15,
    'S03-UDP': 25,
    'S03-UDP-DEST': 13,
    'S03-EGRESS': 59,
    'S03-EARLY': 54,
    'S03-TLS-POLICY': 22,
}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def nearest_function(lines, number):
    for line in reversed(lines[:number]):
        found = FUNCTION.search(line)
        if found:
            return found.group(1)
    raise ValueError(f'no enclosing Rust function before line {number}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--profile', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    pinned = json.loads(RELEASE.read_text())
    binary = args.binary.resolve()
    profile = args.profile.resolve()
    if sha(binary) != pinned['nightly_condition_mapper']['binary_sha256']:
        raise ValueError('release mapping binary differs from pinned build')
    if subprocess.check_output(['git', 'rev-parse', 'HEAD:crates'], cwd=ROOT, text=True).strip() != pinned['crate_tree']:
        raise ValueError('runtime crate tree differs from pinned release source')
    paths = sorted({path for ranges in SCOPES.values() for path in ranges})
    source_paths = [ROOT / 'crates' / path for path in paths]
    sources = {path: source.read_text().splitlines() for path, source in zip(paths, source_paths, strict=True)}
    llvm = Path(subprocess.check_output(['rustc', '+nightly-2026-11-09', '--print', 'sysroot'],
                                        cwd=ROOT, text=True).strip())
    llvm /= 'lib/rustlib/x86_64-unknown-linux-gnu/bin/llvm-cov'
    raw = subprocess.check_output([str(llvm), 'export', str(binary),
                                   f'-instr-profile={profile}', '--skip-functions',
                                   *map(str, source_paths)], cwd=ROOT)
    coverage = json.loads(raw)['data'][0]
    files = {str(Path(row['filename']).relative_to(ROOT / 'crates')): row
             for row in coverage['files']}
    if set(files) != set(paths):
        raise ValueError('release source file map is incomplete')
    scopes = {}
    for scope, ranges in SCOPES.items():
        sites = []
        for path, intervals in ranges.items():
            selected = {}
            for branch in files[path]['branches']:
                line, column = branch[:2]
                if any(start <= line <= end for start, end in intervals):
                    selected[(line, column)] = selected.get((line, column), 0) + 1
            for (line, column), record_count in sorted(selected.items()):
                sites.append({'path': f'crates/{path}', 'line': line, 'column': column,
                              'nearest_function': nearest_function(sources[path], line),
                              'source_line': sources[path][line - 1].strip(),
                              'branch_records': record_count})
        sites.sort(key=lambda row: (row['path'], row['line'], row['column']))
        if len(sites) != EXPECTED_COUNTS[scope]:
            raise ValueError(f'{scope}: release branch site count changed')
        source_only = []
        for path, line, obligation in SOURCE_ONLY.get(scope, ()):
            if any(branch[0] == line for branch in files[path]['branches']):
                raise ValueError(f'{scope}: source-only site now has a compiled branch: {path}:{line}')
            source_only.append({'path': f'crates/{path}', 'line': line,
                                'source_line': sources[path][line - 1].strip(),
                                'obligation': obligation,
                                'classification': 'source-only; pair and daemon occurrence open'})
        scopes[scope] = {'selected_source_ranges': {f'crates/{path}': intervals
                                                      for path, intervals in ranges.items()},
                         'mapped_candidate_sites': len(sites), 'sites': sites,
                         'source_only_obligations': source_only,
                         'classification': 'critical source-range candidates; expression and unsupported-construct review open'}
    all_sites = {(row['path'], row['line'], row['column']) for scope in scopes.values()
                 for row in scope['sites']}
    result = {'schema': 'technitiumdns-rs.s03-release-scope-candidates.v1',
              'release_source_commit': pinned['source_commit'],
              'crate_tree': pinned['crate_tree'],
              'generator_sha256': sha(Path(__file__)),
              'binary_sha256': sha(binary), 'profile_sha256': sha(profile),
              'llvm_export_sha256': hashlib.sha256(raw).hexdigest(),
              'source_sha256': {f'crates/{path}': sha(ROOT / 'crates' / path) for path in paths},
              'scopes': scopes, 'unique_selected_source_locations': len(all_sites),
              'denominator': None, 'coverage_percent': None,
              'status': 'source-range candidate map; full critical classification and pairs pending'}
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({'scopes': {scope: row['mapped_candidate_sites'] for scope, row in scopes.items()},
                      'unique_selected_source_locations': len(all_sites)}, indent=2))


if __name__ == '__main__':
    main()
