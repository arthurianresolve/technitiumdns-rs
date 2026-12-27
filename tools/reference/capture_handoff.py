"""Run the S05/S06 authority and Q027 route trials in a private loopback namespace."""

import argparse
import asyncio
import gzip
from pathlib import Path

import dns
import h2

from capture_authority_handoff import approvals, catalogue, encode, lifecycle, view_trial
from capture_referral_routes import capture as capture_routes
from compare_policy_lists import require
from handoff_cases import ROUTES, orders, provenance
from replay_native_stale_referral import require_isolated_namespace


def capture(binary, output):
    require_isolated_namespace()
    source = provenance('authority', binary)
    output.mkdir(parents=True, exist_ok=False)
    report = dict(source, versions=dict(dnspython=dns.__version__, h2=h2.__version__), passes=[])
    for order, profiles in orders(ROUTES):
        reverse = order == 'reverse'
        row = dict(order=order, lifecycle=[lifecycle(binary, flag) for flag in (reverse, not reverse)],
                   views=view_trial(binary, reverse), approvals=approvals(binary), catalogue=catalogue(binary))
        row['routes'] = asyncio.run(capture_routes(binary, profiles))
        report['passes'].append(row)
        print(order, len(profiles), 'route trials completed', flush=True)
    require(source == provenance('authority', binary), 'handoff inputs changed during capture')
    (output / 'authority.json.gz').write_bytes(gzip.compress(encode(report), mtime=0))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    capture(args.binary.resolve(), args.output)
