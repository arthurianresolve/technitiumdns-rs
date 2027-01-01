"""Pair new Rust route measurements with the independently captured original controls."""

from functools import lru_cache
import ipaddress
import json
from pathlib import Path

from paired_rust_reports import CURRENT, candidates, pinned_replay
from replay_resolver_service import require
from runtime_source import same_runtime_source


ROOT = Path(__file__).resolve().parents[2]


POSITIONS = ('default', 'conditional', 'native')


@lru_cache(maxsize=256, typed=True)
def network(address, prefix):
    """Project a client address onto its selected ECS prefix."""
    require(type(prefix) is int, 'ECS prefix must be an integer')
    return str(ipaddress.ip_network((address, prefix), strict=False))


@lru_cache(maxsize=256, typed=True)
def retained_network(scope):
    """Require a canonical network for a recorded private cache scope."""
    return str(ipaddress.ip_network(scope))


def _rust_routes(folder, digests, require_current, current=CURRENT):
    rust = candidates(folder, digests, require_current=require_current, positions=POSITIONS, current=current)
    return {(role, position): rust[f'{role}-{position}']
            for role in ('stock', 'observer') for position in POSITIONS}


def _original_routes(folder, legacy):
    positions = ('legacy', *POSITIONS) if legacy else POSITIONS
    return {('original', position): json.loads((folder / f'original-{position}.json').read_bytes())
            for position in positions}


def build_matches_capture_runtime(record, root=ROOT):
    """Allow a separately built daemon only when its production inputs match."""
    capture = record['source_commit']
    build = record['build']['source_commit']
    require(type(capture) is str and type(build) is str and len(capture) == len(build) == 40 and
            all(character in '0123456789abcdef' for character in capture + build) and
            (capture == build or same_runtime_source(root, capture, build)),
            'ECS build producer differs')


def route_reports(folder, digests, *, require_current=True, legacy=True, current=CURRENT):
    rust = _rust_routes(folder, digests, require_current, current=current)
    return _original_routes(folder, legacy) | rust


def paired_witnesses(path, field, digests, *, require_current=True):
    """Preserve the frozen original rows and replace only the matching Rust suffix."""
    require(type(require_current) is bool, 'Rust qualification mode must be boolean')
    record = json.loads(path.read_bytes())
    if not require_current:
        return record

    rust = pinned_replay(path.parent, 'witnesses', digests, 'witness')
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


def paired_comparison(folder, digests, *, require_current):
    require(type(require_current) is bool, 'Rust qualification mode must be boolean')
    if not require_current:
        return json.loads((folder / 'comparison.json').read_bytes())
    return pinned_replay(folder, 'comparison', digests, 'comparison')


def validated_routes(folder, digests, validate, *, require_current, legacy=True, controls=(), current=CURRENT):
    """Check current producers first and return records in witness order.

    PIDs can recur when a new run is paired with frozen controls. Reject
    the overlap and identify both captures so the affected run can be repeated.
    """
    owners = dict.fromkeys(controls, 'control')

    def check(records):
        for (role, position), record in records.items():
            found = validate(record, role, position, require_current=require_current)
            label = f'{role}-{position}'
            for pid in found:
                if pid in owners:
                    raise ValueError(f'{folder.name} process reused across captures '
                                     f'(PID {pid} in {owners[pid]} and {label})')
                owners[pid] = label

    if not require_current:
        records = route_reports(folder, digests, require_current=require_current, legacy=legacy, current=current)
        check(records)
        return records, set(owners)

    # A stale producer triggers a separate archive replay. Defer the large
    # original reports so that only that replay decodes and validates them.
    rust = _rust_routes(folder, digests, require_current, current=current)
    check(rust)
    sources = {record['source_commit'] for record in rust.values()}
    require(len(sources) == 1, 'ECS capture producer differs')
    for record in rust.values():
        build_matches_capture_runtime(record)
    require(rust['stock', 'default']['daemon_sha256'] != rust['observer', 'default']['daemon_sha256'],
            'ECS route observer substituted for stock')
    originals = _original_routes(folder, legacy)
    check(originals)
    return originals | rust, set(owners)
