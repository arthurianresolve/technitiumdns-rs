"""Load the paired Rust captures without replacing any frozen original reports."""

import gzip
import hashlib
import json

from replay_resolver_service import require


def candidates(folder, digest, *, require_current, positions=None):
    """The calling verifier pins the legacy group and checks each selected record."""
    require(type(require_current) is bool, 'Rust qualification mode must be boolean')
    suffixes = [''] if positions is None else ['-' + position for position in positions]
    keys = [role + suffix for role in ('stock', 'observer') for suffix in suffixes]
    if not require_current:
        return {key: json.loads((folder / f'{key}.json').read_bytes()) for key in keys}

    data = (folder / 'rust-608c18b5.json.gz').read_bytes()
    require(hashlib.sha256(data).hexdigest() == digest, f'{folder.name} Rust replay digest differs')
    records = json.loads(gzip.decompress(data))
    require(type(records) is dict and set(records) == set(keys), 'Rust replay roles or positions differ')
    for role in ('stock', 'observer'):
        build = records[role + suffixes[0]]['build']
        require(all(records[role + suffix]['build'] == build for suffix in suffixes),
                'Rust replay changed builds across route positions')
    return records
