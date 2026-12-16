"""Paired observation of the original resolver task pool at capacity."""
import hashlib
import json
from pathlib import Path
import struct
import sys

from compare_policy_lists import read_capture, require
from compare_resolver_sharing import packet, question
from compare_resolver_validation import same_record

STEPS = (('', 0), ('active.', 1), ('active.', 2), ('', 3), ('other.', 5))


def normalize(row, spec):
    samples = []
    for exchange, (prefix, offset) in zip(row['steps'], STEPS, strict=True):
        inputs = dict(spec, name=prefix + spec['name'])
        samples.append(packet(exchange, inputs, spec['first_id'] + offset, 0))
    questions = []
    for wire, prefix in zip(row['peer'], ('', 'active.', 'other.'), strict=True):
        name = prefix + spec['name']
        expected = struct.pack('!5H', 0x100, 1, 0, 0, 1) + question(dict(spec, name=name))
        expected += struct.pack('!BHHIH', 0, 41, spec['udp_limit'], 0, 0)
        require(bytes.fromhex(wire)[2:] == expected, 'admission peer request differs')
        questions.append(name)
    return dict(case=spec['case'], queued=row['queued'], completed=row['completedTasks'],
                remaining=row['remaining'], dropped=row['dropped'], replies=samples, peer=questions)


def validate(report, raw, provenance):
    spec = json.loads(raw)
    require(report['input_sha256'] == hashlib.sha256(raw).hexdigest()
            and same_record(report['provenance'], provenance)
            and provenance['observation_ms'] == spec['observation_ms'], 'admission inputs differ')
    replies = [dict(id=spec['first_id'] + offset, answer=spec['address'], rcode=0, ttl=spec['ttl'], ede=[])
               for _, offset in STEPS]
    peer = [prefix + spec['name'] for prefix in ('', 'active.', 'other.')]
    expected = dict(case='S05-ADMISSION-001', queued=50, completed=50, remaining=0,
                    dropped=True, replies=replies, peer=peer)
    require(same_record(report['trial'], expected), 'admission outcome or cleanup differs')


def main(directory, path):
    raw = path.read_bytes()
    provenance = json.loads((path.parent / 'resolver-sharing-reference.json').read_bytes())['provenance']
    processes = set()
    trials = []
    for run in ('a', 'b'):
        header, rows = read_capture(directory / f'reference-{run}.jsonl')
        process = header.pop('process')
        require(type(process) is int and process > 0 and process not in processes, 'admission process reused')
        processes.add(process)
        require(same_record(header, provenance), 'admission provenance differs')
        row, = rows
        trials.append(normalize(row, json.loads(raw)))
    require(same_record(*trials), 'admission runs differ')
    report = dict(input_sha256=hashlib.sha256(raw).hexdigest(), provenance=provenance, trial=trials[0])
    validate(report, raw, provenance)
    (directory / 'resolver-admission-comparison.json').write_text(json.dumps(report, indent=2) + '\n')
    print('Two isolated admission trials agreed on queue saturation, warm hit, shared lookup and recovery.')


if __name__ == '__main__':
    main(*map(Path, sys.argv[1:]))
