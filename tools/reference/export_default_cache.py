"""Project default-feature cache and UDP captures without publishing raw packets."""

import argparse
import gzip
import hashlib
import json
from pathlib import Path

from cache_state_refresh import project
from capture_s05_cache_evidence import SUITES, validate_record
from compare_policy_lists import require
from observe_s05_cache import sha
from replay_udp_port_reuse import validate as validate_reuse


def export(work):
    binaries = {role: sha(work / role) for role in ('stock', 'observer')}
    require(binaries['stock'] != binaries['observer'], 'observer substituted for stock')
    records = []
    for suite in SUITES:
        record = json.loads((work / f'{suite}.json').read_bytes())
        require(record['suite'] == suite, 'wrong default cache schedule')
        validate_record(record)
        for run in record['runs']:
            role = run['variant']
            prefix = work / f"{suite}-{role}-{run['repeat']}"
            require(run['binary_sha256'] == binaries[role] and run['log_sha256'] == sha(prefix.with_suffix('.log')),
                    'default cache executable or log changed')
            original = (json.dumps(run['report'], indent=2) + '\n').encode()
            require(hashlib.sha256(original).hexdigest() == run['report_sha256'],
                    'default cache report differs from the original capture')
            check_snapshots(prefix.with_suffix('.jsonl'), run)
            del run['command']
            run['report'] = project(suite, run['report'])
        records.append(record)
    result = {'schedules.json.gz': compress(records)}
    for role in binaries:
        for repeat in 'ab':
            path = work / f'udp-reuse-{role}-{repeat}.json'
            raw = path.read_bytes()
            record = json.loads(raw)
            validate_reuse(record)
            require(record['binary_sha256'] == binaries[role], 'UDP reuse executable changed')
            check_snapshots(path.with_suffix('.jsonl'), record)
            result[path.name] = raw
    return result


def check_snapshots(path, record):
    rows = [json.loads(row) for row in path.read_text().splitlines()] if path.exists() else []
    require(rows == record['snapshots'], 'retained cache observations changed')


def compress(records):
    data = json.dumps(records, separators=(',', ':'), allow_nan=False).encode()
    require(not any(key in data for key in (b'"wire_hex"', b'"query_hex"', b'"response_hex"',
                    b'"peer_response_hex"', b'/home/', b'/tmp/', b'/mnt/')), 'raw packet or private path in cache report')
    return gzip.compress(data, compresslevel=9, mtime=0)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('work', type=Path)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument('--output', type=Path)
    target.add_argument('--audit', type=Path)
    args = parser.parse_args()
    reports = export(args.work)
    if args.output:
        args.output.mkdir()
    for name, data in reports.items():
        if args.audit:
            require((args.audit / name).read_bytes() == data, f'published {name} differs from retained inputs')
        else:
            (args.output / name).write_bytes(data)
    print(len(SUITES), 'default cache schedules and four literal UDP reuse reports checked.')
