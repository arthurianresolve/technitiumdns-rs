"""Load the paired Rust captures without replacing any frozen original reports."""

import gzip
import hashlib
import json

from replay_resolver_service import require


PREVIOUS = '608c18b5'
CURRENT = 'd91aae8d'


def pinned_replay(folder, stem, digests, label):
    """Check both generations before decoding the current capture. Never fall back."""
    require(type(digests) is dict and set(digests) == {PREVIOUS, CURRENT},
            f'{label} revisions differ')
    extension = 'json' if stem == 'comparison' else 'json.gz'

    def checked_bytes(revision):
        path = folder / f'{stem}-{revision}.{extension}'
        data = path.read_bytes()
        require(hashlib.sha256(data).hexdigest() == digests[revision],
                f'{folder.name} {label} digest differs at {revision}')
        return data

    checked_bytes(PREVIOUS)
    data = checked_bytes(CURRENT)
    return json.loads(data if extension == 'json' else gzip.decompress(data))


def candidates(folder, digests, *, require_current, positions=None):
    """The calling verifier pins the legacy group and checks each selected record."""
    require(type(require_current) is bool, 'Rust qualification mode must be boolean')
    suffixes = [''] if positions is None else ['-' + position for position in positions]
    keys = [role + suffix for role in ('stock', 'observer') for suffix in suffixes]
    if not require_current:
        return {key: json.loads((folder / f'{key}.json').read_bytes()) for key in keys}

    records = pinned_replay(folder, 'rust', digests, 'Rust replay')
    require(type(records) is dict and set(records) == set(keys), 'Rust replay roles or positions differ')
    for role in ('stock', 'observer'):
        build = records[role + suffixes[0]]['build']
        require(all(records[role + suffix]['build'] == build for suffix in suffixes),
                'Rust replay changed builds across route positions')
    return records
