"""S15-IO-001. Isolate UDP payload lifetime, reuse and transfer at fixed socket capacity."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import select
import struct
import subprocess
import tempfile

from burst_trial import (NATIVE, PAIRS, channel, ingress_cases, packets, prime, process,
                         query, record_environment, reduce_phase, require, require_loopback,
                         sources, timed, NAMES)
from reuse_build import ACTORS, HERE, sha
from socket_trial import verify


PROFILES = ('mixed', 'short', 'padded')


def schedule(series):
    # Balance all four positions within each four blocks. Reverse each
    # adjacent pair, and change which actor leads in the second series.
    for pair in range(PAIRS):
        order = ACTORS if (pair // 2 + series) % 2 == 0 else (
            'early', 'handoff', 'stock', 'copy-pool')
        offset = (pair + series) % len(PROFILES)
        for profile in PROFILES[offset:] + PROFILES[:offset]:
            for actor in reversed(order) if (pair + series) % 2 else order:
                yield pair, profile, actor


def workloads():
    mixed = packets()
    result = {'mixed': mixed}
    for profile, (template, _) in zip(PROFILES[1:], mixed[:2], strict=True):
        result[profile] = [(req[:2] + template[2:], reply) for req, reply in mixed]
    return result


def inputs(wires):
    files = [Path(__file__), HERE / 'overlay.py', HERE / 'burst_build.py', HERE / 'referral.py']
    return dict(sources={**sources(), **{p.name: sha(p) for p in files}},
                workloads={name: hashlib.sha256(b''.join(q + a for q, a in rows)).hexdigest()
                           for name, rows in wires.items()})


def boundary(actor, binary):
    """Interleave valid, truncated and oversized datagrams on a warm listener."""
    with tempfile.TemporaryDirectory() as folder, channel() as peer, channel() as client:
        with process(actor, binary, folder, peer, None) as (_, address):
            client.connect(address)
            prime(peer, client, 'warm', 1)
            for ident, size in enumerate((4096, 11, 0, 4097, 0, 4096, 0), 2):
                wire = query(ident, NAMES['warm'], 1, 0x100)
                if size == 11:
                    wire = wire[:11]
                elif size:
                    n = size - len(wire) - 4
                    wire = wire[:-2] + struct.pack('!HHH', n + 4, 12, n) + bytes(n)
                client.send(wire)
                if size in (11, 4097):
                    require(not select.select([client, peer], [], [], 0.05)[0], 'invalid datagram accepted')
                else:
                    verify(client.recv(4096), wire, 'warm')
            require(not select.select([client, peer], [], [], 0.05)[0], 'late reply or upstream work')
            client.send(query(9, NAMES['negative'], 1, 0x100))
            peer.recvfrom(4096)  # Shut down with a pending request.


def control(actor, binary):
    boundary(actor, binary)
    with tempfile.TemporaryDirectory() as folder:
        data = ingress_cases(binary, Path(folder))
        start = 3
        result = {}
        for name, scenario in zip(NATIVE, data['scenarios'], strict=True):
            require(scenario['scenario'] == name, 'control order differs')
            row, start = reduce_phase(name, scenario, start)
            result[name] = row[:3]
        return result


def capture(source, output, series):
    require_loopback()
    require(Path('/proc/sys/net/core/rmem_default').read_text().strip() == '212992',
            'default queue changed')
    build = json.loads((source / 'reuse.json').read_bytes())
    sender, server = sorted(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {sender})
    wires = workloads()
    output.mkdir()

    def check_build():
        for actor in ACTORS:
            require(sha(source / actor) == build['actors'][actor]['binary'], 'executable changed')

    check_build()
    record = dict(case='S15-IO-001', target_credit=0, series=series, build=build, cpus=[sender, server],
                  host=record_environment.host_environment(), inputs=inputs(wires),
                  rustc=subprocess.check_output(['rustc', '+1.99.1', '-Vv'], text=True),
                  controls={actor: control(actor, source / actor) for actor in ACTORS}, runs=[])
    print('Ingress, size boundaries, pending shutdown and restart passed', flush=True)
    with (output / 'runs.jsonl').open('x') as raw:
        for pair, profile, actor in schedule(series):
            pressure = Path('/proc/pressure/cpu').read_text().splitlines()[0]
            with tempfile.TemporaryDirectory() as folder:
                result = timed(source / actor, Path(folder), wires[profile], server)
            row = dict(pair=pair, profile=profile, actor=actor, pressure=pressure, **result)
            raw.write(json.dumps(row) + '\n')
            raw.flush()
            record['runs'].append(row)
            if len(record['runs']) % 12 == 0:
                print('Finished block', pair, flush=True)
    check_build()
    require(record['inputs'] == inputs(wires), 'harness changed')
    (output / 'capture.json').write_text(json.dumps(record, separators=(',', ':')) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('series', type=int, choices=(0, 1))
    args = parser.parse_args()
    capture(args.source.resolve(), args.output.resolve(), args.series)
