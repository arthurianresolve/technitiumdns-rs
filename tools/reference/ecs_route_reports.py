"""Pair new Rust route measurements with the independently captured original controls."""

import gzip
import hashlib
import json

from paired_rust_reports import candidates
from replay_resolver_service import require


POSITIONS = ('default', 'conditional', 'native')


def route_reports(folder, digest, *, require_current=True, legacy=True):
    rust = candidates(folder, digest, require_current=require_current, positions=POSITIONS)
    originals = ('legacy', *POSITIONS) if legacy else POSITIONS
    records = {('original', position): json.loads((folder / f'original-{position}.json').read_bytes())
               for position in originals}
    for role in ('stock', 'observer'):
        for position in POSITIONS:
            records[role, position] = rust[f'{role}-{position}']
    return records


def paired_witnesses(path, field, digest, *, require_current=True):
    """Preserve the frozen original rows and replace only the matching Rust suffix."""
    require(type(require_current) is bool, 'Rust qualification mode must be boolean')
    record = json.loads(path.read_bytes())
    if not require_current:
        return record

    data = (path.parent / 'witnesses-608c18b5.json.gz').read_bytes()
    require(hashlib.sha256(data).hexdigest() == digest, f'{path.parent.name} witness digest differs')
    rust = json.loads(gzip.decompress(data))
    original = [row for row in record[field] if row['role'] == 'original']
    archived = record[field][len(original):]
    require(record[field][:len(original)] == original and original and archived and
            type(rust) is list and len(rust) == len(archived), 'ECS witness coverage differs')
    for row, prior in zip(rust, archived, strict=True):
        require(set(row) == {'role', 'position', 'source_commit', 'witness'} and
                row['role'] in ('stock', 'observer') and
                (row['role'], row['position']) == (prior['role'], prior['position']),
                'ECS witness role or position differs')
    record[field] = original + rust
    return record


def paired_comparison(folder, digest, *, require_current):
    require(type(require_current) is bool, 'Rust qualification mode must be boolean')
    if not require_current:
        return json.loads((folder / 'comparison.json').read_bytes())
    data = (folder / 'comparison-608c18b5.json').read_bytes()
    require(hashlib.sha256(data).hexdigest() == digest, f'{folder.name} comparison digest differs')
    return json.loads(data)


def validated_routes(folder, digest, validate, *, require_current, legacy=True, controls=()):
    """Validate all roles in witness order, including disjointness with parent processes."""
    records = route_reports(folder, digest, require_current=require_current, legacy=legacy)
    ids = set(controls)
    sources = set()
    for (role, position), record in records.items():
        found = validate(record, role, position, require_current=require_current)
        require(ids.isdisjoint(found), f'{folder.name} process reused across captures')
        ids.update(found)
        if require_current and role != 'original':
            sources.add(record['source_commit'])
            require(record['source_commit'] == record['build']['source_commit'], 'ECS build producer differs')
    if require_current:
        require(len(sources) == 1, 'ECS route capture mixed producer commits')
        require(records['stock', 'default']['daemon_sha256'] != records['observer', 'default']['daemon_sha256'],
                'ECS route observer substituted for stock')
    return records, ids
