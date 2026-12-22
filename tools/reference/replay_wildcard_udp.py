#!/usr/bin/env python3
"""Check two Rust wildcard UDP process runs against the frozen Q045 reference."""

import argparse
import hashlib
from pathlib import Path

from compare_policy_lists import require
from compare_wildcard_udp import ROOT, compare, frozen_reference, summarize
from runtime_source import validate_runtime_source


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--require-current', action='store_true')
    args = parser.parse_args()
    candidate = summarize(args.run, 'rust')
    compare(frozen_reference(), candidate)
    require(candidate['binary_sha256'] == hashlib.sha256(args.binary.read_bytes()).hexdigest(),
            'Rust daemon binary differs from capture')
    if args.require_current:
        validate_runtime_source(candidate['runtime_source'], ROOT, candidate['commit'])
    print('Q045 Rust socket replay: 12 DNS replies, scoped link-local source, '
          'distinct processes and collision/rebind controls passed')


if __name__ == '__main__':
    main()
