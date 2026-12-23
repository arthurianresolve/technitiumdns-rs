#!/usr/bin/env python3
"""Build the isolated parser and retain all tracked project Rust syntax facts."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools/reference'))

from runtime_source import objects
from s03_daemon_loopback_policy import ROOT, sha
from s03_release_inventory import file_census
from s03_source_syntax import (
    PARSER_SCHEMA, PATTERN_STATUS, SCHEMA, TOOL, dep_info_sources, inputs, pattern_totals, record_id, totals, validate,
)


def run(command, **kwargs):
    return subprocess.run(command, cwd=ROOT, check=True, capture_output=True, **kwargs)


def collect(binary, work):
    folder = ROOT / 'evidence/s03/current'
    base = json.loads((folder / 'map.json').read_bytes())
    release = json.loads((folder / 'release-inventory.json').read_bytes())
    if sha(binary) != base['binary_sha256']:
        raise ValueError('S03 source inventory daemon differs')
    work.mkdir(parents=True, exist_ok=True)
    target = ROOT / '.reference/source-inventory-target'
    env = dict(os.environ, CARGO_TARGET_DIR=str(target), RUSTFLAGS='')
    env.pop('CARGO_ENCODED_RUSTFLAGS', None)
    manifest = TOOL + '/Cargo.toml'
    for command in ('test', 'build'):
        result = run(['cargo', '+1.99.1', command, '--manifest-path', manifest, '--locked', '--offline'], env=env)
        (work / f'parser-{command}.log').write_bytes(result.stdout + result.stderr)
    parser = target / 'debug/tdns-source-inventory'
    files = {}
    for path, count in file_census(ROOT, base['commit']).items():
        if not path.startswith('crates/'):
            continue
        raw = run([parser, ROOT / path])
        if raw.stderr:
            raise ValueError('S03 source parser diagnostic')
        parsed = json.loads(raw.stdout)
        if parsed['schema'] != PARSER_SCHEMA or parsed['syn'] != '3.0.6':
            raise ValueError('S03 source parser version differs')
        source = (ROOT / path).read_bytes()
        for row in parsed['records']:
            row['id'] = record_id(path, row)
            start, end = row['location']['bytes']
            row['source_sha256'] = sha256(source[start:end]).hexdigest()
        files[path] = dict(source_sha256=sha(ROOT / path), llvm_file_records=count, records=parsed['records'])
    dep_info = binary.with_suffix('.d')
    retained = dep_info_sources(ROOT, binary, dep_info.read_text())
    report = dict(schema=SCHEMA, pattern_status=PATTERN_STATUS,
                  review_status='pending independent tool and source review',
                  scope_status='before cfg and macro expansion; no critical denominator',
                  measurement_status='no runtime observation or condition-pair credit',
                  dep_info_status='retained compiler input list; build reproduction gap remains',
                  release_critical_denominator=None, release_coverage_percent=None,
                  source_commit=base['commit'], source_snapshot=dict(schema=1, objects=objects(ROOT, base['commit'])),
                  binary_sha256=sha(binary), inputs=inputs(ROOT),
                  parser=dict(syn='3.0.6', sha256=sha(parser), rustc=run(['rustc', '+1.99.1', '-vV']).stdout.decode(),
                              qualification_status='engineering controls passed; independent review pending'),
                  dep_info_sha256=sha(dep_info), retained_compiler_inputs=retained, files=files,
                  totals=totals(files), pattern_totals=pattern_totals(files))
    validate(ROOT, base, release, report)
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--replay', action='store_true')
    args = parser.parse_args()
    result = collect(args.binary.resolve(), args.directory.resolve())
    data = json.dumps(result, separators=(',', ':')) + '\n'
    target = args.directory / 'source-syntax.json'
    if args.replay:
        if target.read_text() != data:
            raise ValueError('S03 source syntax replay differs')
    else:
        target.write_text(data)
    print(result['totals'])
