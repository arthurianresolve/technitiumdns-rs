#!/usr/bin/env python3
"""Replay the release ledger's functional cases with the packaged Rust 1.99.1 daemon."""

import argparse
import asyncio
from contextlib import chdir
import json
from pathlib import Path
import socket
import tempfile

import s03_recapture as replay
from s03_daemon_loopback_policy import sha, run
import s03_credit
import s03_doq_cases
import s03_doq_cold
import s03_edges
import s03_leases
import s03_supplement
import s03_udp_sections
from verify_current_transport import DUAL_BUILD_GROUPS, GROUPS


def setup(folder, group):
    if socket.if_nameindex() != [(1, 'lo')]:
        raise ValueError('requires fresh network namespace')
    if group in replay.SUITES:
        replay.setup(folder, replay.SUITES[group][0])
    elif group in ('edges', 'leases', 'doq'):
        replay.setup(folder, replay.upstreams)
    elif group in ('cold', 'pressure'):
        from doq_cache_trials import certificates, require_isolated_namespace
        require_isolated_namespace()
        if group == 'pressure':
            certificates(folder)
    elif group == 'extra':
        run('ip', 'link', 'set', 'lo', 'up')
        run('ip', 'addr', 'add', '192.0.2.1/32', 'dev', 'lo')
    else:
        replay.setup(folder, replay.streams)


def exercise(group, case, binary, folder):
    raw = folder / 'unexpected.profraw'
    if group == 'matrix':
        outcome = replay.matrix.capture(case, folder, raw, binary)
    elif group == 'streams':
        outcome = replay.streams.capture(case, folder, binary, raw)
    elif group in replay.SUITES:
        outcome = replay.SUITES[group][0].capture(binary, folder, case, raw)
    elif group == 'extra':
        with tempfile.TemporaryDirectory(dir=folder) as temp:
            outcome = s03_supplement.observe(binary, case, Path(temp), raw)
    elif group == 'doq':
        outcome = asyncio.run(s03_doq_cases.observe(binary, case, folder, raw))
    elif group == 'cold':
        with tempfile.TemporaryDirectory(dir=folder) as temp:
            outcome = asyncio.run(s03_doq_cold.observe(binary, Path(temp), raw))
    elif group == 'pressure':
        from doq_cache_trials import run as pressure
        outcome = pressure(binary, binary, folder, case)
    elif group == 'sections':
        outcome = s03_udp_sections.capture(binary, case, raw)
    elif group == 'leases':
        outcome = s03_leases.observe(binary, folder, case, raw)
    elif group == 'credit':
        outcome = s03_credit.observe(binary, case, folder, raw)
    elif group == 'edges':
        outcome = s03_edges.capture(binary, case, folder, raw)
    else:
        raise ValueError('unknown group')
    if any(folder.glob('*.profraw')):
        raise ValueError('unexpected instrumented binary')
    return outcome


def capture(group, binary, work):
    if group in DUAL_BUILD_GROUPS:
        raise ValueError('this collector already exercises both builds')
    cases = json.loads((work / f'{group}.json').read_bytes())['trials'][0]
    target = work / 'ordinary' / (group + '.json')
    target.parent.mkdir(exist_ok=True, mode=0o700)
    record = dict(daemon=sha(binary), collector=sha(Path(__file__)), trials=[{}, {}])
    with tempfile.TemporaryDirectory(dir=target.parent) as temp:
        folder = Path(temp)
        setup(folder, group)
        with chdir(folder):
            for n, trial in enumerate(record['trials']):
                for case, row in cases.items():
                    result = exercise(group, case, binary, folder)
                    if result != row['outcome']:
                        raise ValueError((group, case, result, row['outcome']))
                    trial[case] = result
                    print(group, n, case, flush=True)
    if sha(binary) != record['daemon']:
        raise ValueError('daemon changed')
    target.write_text(json.dumps(record) + '\n')


def assemble(binary, work):
    output = dict(daemon=sha(binary), collector=sha(Path(__file__)), groups={})
    for group in GROUPS:
        if group in DUAL_BUILD_GROUPS:
            continue
        record = json.loads((work / 'ordinary' / (group + '.json')).read_bytes())
        if any(output[k] != record[k] for k in ('daemon', 'collector')):
            raise ValueError('ordinary build or collector differs')
        output['groups'][group] = record['trials']
    (work / 'ordinary.json').write_text(json.dumps(output, separators=(',', ':')) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('directory', type=Path)
    parser.add_argument('group', choices=(*GROUPS, 'assemble'))
    args = parser.parse_args()
    binary, directory = args.binary.resolve(), args.directory.resolve()
    if args.group == 'assemble':
        assemble(binary, directory)
    else:
        capture(args.group, binary, directory)
