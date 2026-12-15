#!/usr/bin/env python3
"""Offline exact TTL comparison and audited failure reasons; Python standard library only."""
import importlib.util
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('ttl', ROOT / '.agents/skills/technitium-rust-migration/scripts/check_ttl.py')
ttl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ttl)


def compare(seeds, first, second):
    import hashlib
    data = seeds.read_bytes().replace(b'\r\n', b'\n')
    if hashlib.sha256(data).hexdigest() != ttl.SEED_SHA256:
        raise ValueError('seed digest mismatch')
    if first.samefile(second):
        raise ValueError('captures must be distinct files')
    operations = {r['id']: r['operation'] for r in ttl.read_rows(data)}
    categories = {'System.FormatException', 'System.OverflowException'}
    a = ttl.check(ttl.read_rows(first.read_bytes()), operations, categories)
    b = ttl.check(ttl.read_rows(second.read_bytes()), operations, categories)
    ttl.compare(a, b)
    rows = list(a.values())
    success = next(r for r in rows if 'seconds' in r)
    error = next(r for r in rows if 'error' in r)
    changed = {'id': success['id'], 'seconds': success['seconds'] + (1 if success['seconds'] < ttl.U32_MAX else -1)}
    controls = []
    for label, mutated, reason in (
        ('one-second', [changed if r is success else r for r in rows], 'seconds differs'),
        ('missing-id', rows[:-1], 'missing ID'),
        ('duplicate-id', rows + [rows[0]], 'duplicate ID'),
        ('error-to-value', [{'id': error['id'], 'seconds': 0} if r is error else r for r in rows], 'error differs'),
    ):
        try:
            ttl.compare(a, ttl.check(mutated, operations, categories))
        except ValueError as exc:
            if reason not in str(exc):
                raise
            controls.append({'control': label, 'rejected': True, 'reason': str(exc)})
        else:
            raise AssertionError('control accepted: ' + label)
    return {'matches': len(a), 'reference_sha256': hashlib.sha256(first.read_bytes()).hexdigest(),
            'observed_sha256': hashlib.sha256(second.read_bytes()).hexdigest(),
            'controls': controls, 'review': 'pending; equality alone does not freeze expectations'}


if __name__ == '__main__':
    print(json.dumps(compare(*map(Path, sys.argv[1:])), indent=2))
