#!/usr/bin/env python3
"""Reproduce the source/LLVM crosswalk from pinned, separately verified inputs."""

import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools/reference'))

from s03_daemon_loopback_policy import ROOT
from s03_source_crosswalk import MAPS, derive


def collect():
    folder = ROOT / 'evidence/s03/current'
    read = lambda name: json.loads((folder / f'{name}.json').read_bytes())
    maps = {name: read(name) for name in MAPS}
    return derive(ROOT, read('source-syntax'), maps['release-inventory'], maps)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report', type=Path)
    parser.add_argument('--replay', action='store_true')
    args = parser.parse_args()
    data = collect()
    encoded = json.dumps(data, separators=(',', ':')) + '\n'
    if args.replay:
        if args.report.read_text() != encoded:
            raise ValueError('S03 source crosswalk replay differs')
    else:
        args.report.write_text(encoded)
    print(data['totals'])
