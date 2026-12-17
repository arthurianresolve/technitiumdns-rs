"""Reconcile S06 handshake observations and short Linux release measurements."""
import hashlib
from pathlib import Path

from compare_policy_lists import require

FROZEN = Path(__file__).resolve().parents[2] / 'evidence/s06/encrypted-limits.txt'
DIGEST = '8160b3f62650e3c8f29e1132779a9f19a3ac6c113e6d991a672887e1e25f8326'


def fields(line, case, protocol):
    name, transport, *items = line.split()
    require((name, transport) == (case, protocol), 'wrong case or transport')
    row = dict(item.split('=', 1) for item in items)
    require(len(row) == len(items), 'duplicate observation field')
    return row


def sessions(lines, protocol):
    quic = protocol in ('Doq', 'Doh3')
    ticket = 2**32 - 1 if quic else 4096
    for i, line in enumerate(lines):
        expected = dict(limit=str(ticket if i < 2 else 0), offered=str(i in (1, 2)).lower(),
                        accepted=str(i == 1).lower(), before_followup=str(int(quic and i == 1)), followup='1')
        if quic:
            expected['identity'] = 'rotated' if i == 4 else 'issuer'
        else:
            expected['kind'] = 'Full' if i in (0, 4) else 'Resumed'
        require(fields(line, 'S03-EARLY-001', protocol) == expected, f'{protocol} session {i + 1} drift')


def limits(line, protocol):
    r = {k: int(v) for k, v in fields(line, 'S03-EARLY-002', protocol).items()}
    dot = protocol == 'Dot'
    require(all(v >= 0 for v in r.values()), 'negative measurement')
    require(r['cycles'] == r['pending'] == r['released'] == r['replies'] == 24
            and r['peak_pending'] == 1 and r['large'] >= 24 and r['expired'] == (24 if dot else 0)
            and r['max_hold_us'] >= (200000 if dot else 150000)
            and r['max_drop_us'] <= (1000000 if dot else 100000), f'{protocol} lookup or recovery gap')
    require(r['stalled'] == r['server_resets'] == r['drained'] == (0 if dot else 768)
            and r['peak_stalled'] == (0 if dot else 16) and r['reused'] == (0 if dot else 384)
            and r['max_reset_lag_us'] <= (0 if dot else 75000), f'{protocol} stream accounting gap')
    require(0 < r['sampled_tasks'] <= 32 and r['remaining_tasks'] == 0
            and 0 < r['max_cycle_ms'] <= 2000 and 0 < r['shutdown_us'] <= 1000000
            and 0 < r['elapsed_ms'] <= 30000 and r['hz'] > 0 and 0 < r['cpu_ms'] <= 5000
            and 0 < r['baseline_kib'] <= r['peak_kib'] <= 96 * 1024
            and 0 < r['settled_kib'] <= min(r['peak_kib'], r['baseline_kib'] + 16 * 1024),
            f'{protocol} resource budget exceeded')


def check(lines):
    require(len(lines) == 48, 'expected two complete sets of handshake and listener measurements')
    for offset in (0, 24):
        for index, protocol in enumerate(('Doq', 'Doh3', 'Dot', 'Doh2')):
            start = offset + 5 * index
            sessions(lines[start:start + 5], protocol)
        for index, protocol in enumerate(('Dot', 'Doh2', 'Doq', 'Doh3')):
            limits(lines[offset + 20 + index], protocol)


def verify():
    data = FROZEN.read_bytes()
    require(hashlib.sha256(data).hexdigest() == DIGEST, 'encrypted measurements changed')
    check(data.decode().splitlines())
