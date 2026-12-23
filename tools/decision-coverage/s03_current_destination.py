#!/usr/bin/env python3
"""Check both Destination::new call sites against the refreshed daemon matrix."""

import argparse
import gzip
import json
from pathlib import Path
import tempfile

import s03_udp_d01_callsite as d01
from s03_matrix import CASES, llvm_tools, sha


def collect(binary, work):
    base = json.loads((work / 'map.json').read_bytes())
    matrix = json.loads((work / 'matrix.json').read_bytes())
    if base['binary_sha256'] != sha(binary) or matrix['map_sha256'] != sha(work / 'map.json'):
        raise ValueError('destination map or binary differs')
    d01.BINARY = binary
    llvm = llvm_tools()
    observations = []
    with tempfile.TemporaryDirectory() as temp:
        for n, trial in enumerate(matrix['trials']):
            for case in ('plain', 'wild'):
                raw = Path(temp) / f'{case}-{n}.profraw'
                raw.write_bytes(gzip.decompress((work / 'matrix' / f'{n}-{CASES.index(case)}.gz').read_bytes()))
                if sha(raw) != trial[case]['profile_sha256']:
                    raise ValueError('destination matrix profile differs')
                calls, site, export = d01.extract(raw, Path(temp), llvm)
                observations.append(dict(case=case, trial=n, profile_sha256=sha(raw), calls=calls,
                                         site=site, export_sha256=export))
    return dict(observations=observations, collector_sha256=sha(Path(__file__)), extractor_sha256=sha(Path(d01.__file__)))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('work', type=Path)
    args = parser.parse_args()
    result = collect(args.binary.resolve(), args.work.resolve())
    (args.work / 'destination.json').write_text(json.dumps(result, indent=2) + '\n')
