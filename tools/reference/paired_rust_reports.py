"""Load the paired Rust captures without replacing any frozen original reports."""

import gzip
import hashlib
import json

from replay_resolver_service import require


ARCHIVES = ('608c18b5', 'd91aae8d')
CURRENT = 'ee75756b'
# These schedules also retain additional captures.
ACCOUNTING_REPLAYS = {'pinned-pq-positive', 'native-zero-coexistence', 'signed-zero-denial'}
# These schedules were repeated with nonblocking daemon shutdown.
VIEW_REPLAYS = {'overlap-views': '946a9264', 'source-zero-views': '946a9264'}
PREVIOUS_CURRENTS = {
    'native-zero-coexistence': ('ee75756b',),
    'source-zero-routes': ('ee75756b',),
    'source-zero-routes-58463a79': ('ee75756b',),
}


def pinned_replay(folder, stem, digests, label, *, current=CURRENT):
    """Check every archived digest before decoding the current capture."""
    archives = (*ARCHIVES, VIEW_REPLAYS.get(folder.name, 'a7330b6f'), '0ffdc971', 'b142287c')
    if folder.name in ACCOUNTING_REPLAYS:
        archives = (*archives, 'bc8be5d9', '6e772bdb', '97b09ef5', '83de0832')
    archives = (*archives, *PREVIOUS_CURRENTS.get(folder.name, ()))
    require(type(current) is str and len(current) == 8 and
            all(character in '0123456789abcdef' for character in current),
            f'{label} current revision is malformed')
    require(type(digests) is dict and set(digests) == {*archives, current},
            f'{label} revisions differ')
    extension = 'json' if stem == 'comparison' else 'json.gz'

    def checked_bytes(revision):
        path = folder / f'{stem}-{revision}.{extension}'
        data = path.read_bytes()
        require(hashlib.sha256(data).hexdigest() == digests[revision],
                f'{folder.name} {label} digest differs at {revision}')
        return data

    for revision in archives:
        checked_bytes(revision)
    data = checked_bytes(current)
    return json.loads(data if extension == 'json' else gzip.decompress(data))


def candidates(folder, digests, *, require_current, positions=None, current=CURRENT):
    """The calling verifier pins the legacy group and checks each selected record."""
    require(type(require_current) is bool, 'Rust qualification mode must be boolean')
    suffixes = [''] if positions is None else ['-' + position for position in positions]
    keys = [role + suffix for role in ('stock', 'observer') for suffix in suffixes]
    if not require_current:
        return {key: json.loads((folder / f'{key}.json').read_bytes()) for key in keys}

    records = pinned_replay(folder, 'rust', digests, 'Rust replay', current=current)
    require(type(records) is dict and set(records) == set(keys), 'Rust replay roles or positions differ')
    for role in ('stock', 'observer'):
        build = records[role + suffixes[0]]['build']
        require(all(records[role + suffix]['build'] == build for suffix in suffixes),
                'Rust replay changed builds across route positions')
    return records
