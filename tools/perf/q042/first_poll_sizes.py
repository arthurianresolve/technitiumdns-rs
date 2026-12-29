"""Repeat the first-poll comparison at each end of the mixed packet schedule."""

import argparse
import hashlib
import json
from pathlib import Path
from unittest.mock import patch

import first_poll_trial as trial
from idle_trial import require, sha, traffic, workloads


PROFILES = ('short', 'padded')


def fixed_size(profile):
    mixed, identity = traffic()
    original = workloads()[profile]
    template = original[0][0][2:]
    wires = [(q[:2] + template, reply) for q, reply in mixed]
    require(wires[:len(original)] == original, 'original size profile changed')
    return wires, dict(previous=identity['previous'], profile=profile, driver=sha(Path(__file__)),
                       extended=hashlib.sha256(b''.join(q + a for q, a in wires)).hexdigest())


def summarize(record):
    profile = record['workload']['profile']
    require(profile in PROFILES, 'unexpected packet size')
    with patch.object(trial, 'traffic', lambda: fixed_size(profile)):
        return trial.summarize(record)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('series', type=int, choices=(0, 1))
    parser.add_argument('profile', choices=PROFILES)
    args = parser.parse_args()
    with patch.object(trial, 'traffic', lambda: fixed_size(args.profile)):
        trial.capture(args.source.resolve(), args.output.resolve(), args.series)
    record = json.loads((args.output / 'capture.json').read_bytes())
    (args.output / 'summary.json').write_text(json.dumps(summarize(record), separators=(',', ':')) + '\n')
