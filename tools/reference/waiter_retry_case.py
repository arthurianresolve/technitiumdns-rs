"""Frozen default-worker retries with independently observed original outcomes."""

import json
from pathlib import Path
import re
import struct
import subprocess

import capture_waiter_deadlines as parent
from committed_sources import source_digests
from compare_policy_lists import require

ROOT = parent.ROOT
INPUT = 'evidence/s05/waiter-retry-deadlines/inputs.json'
BODY = 'tools/reference/waiter_retry_deadline_body.cs'
SELF = 'tools/reference/capture_waiter_retry_deadlines.py'
VERIFIER = 'tools/reference/verify_waiter_retry_deadlines.py'


def spec(*, legacy=False):
    """Preserve the original retry window for archived four-second workers."""
    data = json.loads((ROOT / INPUT).read_bytes())
    for item in data['parents'].values():
        require(parent.sha(ROOT / item['path']) == item['sha256'], 'retry deadline parent changed')
    if not legacy:
        # Keep the original 125 ms separation between the retry and caller expiry.
        data.update(schema=2, schedule='default-worker-retry-caller-deadlines-v2',
                    worker_ms=12_000, native_peer_budget_ms=11_750, native_edns_attempt_ms=5875,
                    original_peer_ms=5875, caller_ms=6000, ingress_ms=7000)
    return data


def native_parent_reference(value=None):
    reference = spec()['parents']['deadline_refresh'] if value is None else value
    require(type(reference) is dict and set(reference) == {'path', 'sha256'} and type(reference['path']) is str and
            type(reference['sha256']) is str and re.fullmatch('[a-f0-9]{64}', reference['sha256']) is not None,
            'retry native parent reference malformed')
    path = Path(reference['path']); target = (ROOT / path).resolve()
    require(not path.is_absolute() and '..' not in path.parts and path.parts[:2] == ('evidence', 's05') and
            path.name == 'report.json' and target.is_relative_to(ROOT) and target.is_file() and
            parent.sha(target) == reference['sha256'], 'retry native parent reference changed')
    return reference


def sources(native_parent=None):
    reference = native_parent_reference(native_parent)
    return tuple(dict.fromkeys((INPUT, BODY, SELF, VERIFIER, 'tools/reference/waiter_retry_case.py',
                               *parent.SOURCES, *(p['path'] for p in spec()['parents'].values()), reference['path'])))


def source(commit, *, current=False, native_parent=None):
    result = source_digests(ROOT, commit, sources(native_parent))
    require(not current or all(parent.sha(ROOT / p) == digest for p, digest in result.items()),
            'retry deadline producer is dirty')
    return result


def profiles():
    data = spec()
    common = [(role, 'common', 'control', ['udp', 'udp'], r)
              for role in ('legacy', 'original', 'stock', 'observer') for r in data['repeats']]
    trials = [(role, 'deadline', order, pair, r) for role in ('original', 'stock', 'observer')
              for order in data['orders'] for pair in data['transports'] for r in data['repeats']]
    return sorted(common + trials, key=lambda p: p[0] not in ('legacy', 'original'))


def original_source(commit=None):
    """Reconstruct the original probe with the retry schedule used for that run."""
    body = ((ROOT / BODY).read_text() if commit is None else
            subprocess.check_output(['git', 'show', f'{commit}:{BODY}'], cwd=ROOT, text=True))
    program = parent.case.original_source((ROOT / parent.case.original.BASE).read_text())
    before = (ROOT / parent.case.CS_BODY).read_text()
    require(program.count(before) == 1, 'retry deadline original body anchor changed')
    return program.replace(before, body)


def response(query, address, *, edns, ttl=None):
    if ttl is None:
        ttl = spec()['ttl']
    name = 'held.waiter.example'
    question = b''.join(bytes([len(label)]) + label.encode('ascii') for label in name.split('.')) + b'\0\0\1\0\1'
    header = struct.pack('!6H', int.from_bytes(query[:2], 'big'), 0x8180, 1, 1, 0, int(edns))
    answer = struct.pack('!HHHIH4B', 0xc00c, 1, 1, ttl, 4, *(int(v) for v in address.split('.')))
    option = struct.pack('!BHHIH', 0, 41, 1232, 0, 0) if edns else b''
    return header + question + answer + option


def native_config(*, caller_ms=None):
    # Omit worker_ms so the daemon's actual default is exercised.
    return dict(views=[dict(clients='127.0.0.0/8', default=dict(address='127.0.0.12:8854', mode='udp', validate=False))],
                limits=dict(workers=1, queue=0, waiters=4, entries=1, client_ms=spec()['caller_ms'] if caller_ms is None else caller_ms))
