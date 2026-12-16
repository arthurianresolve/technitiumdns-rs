"""Decode the fresh-answer prefetch trial independently of either cache."""
import hashlib
import json
from pathlib import Path
import struct
import sys

from compare_policy_lists import read_capture, require
from compare_resolver_sharing import packet, question
from compare_resolver_validation import same_record
from policy_report_wire import record_sections

PHASES = ('prime', 'disabled', 'ineligible', 'above_trigger', 'trigger', 'pending', 'replacement')


def normalize(row, spec):
    require(len(row['upstream']) == 2, 'prefetch peer count differs')
    for wire in row['upstream']:
        expected = struct.pack('!5H', 0x100, 1, 0, 0, 1) + question(spec)
        expected += struct.pack('!BHHIH', 0, 41, spec['udp_limit'], 0, 0)
        require(bytes.fromhex(wire)[2:] == expected, 'unexpected upstream prefetch question')
    values = {}
    for i, (phase, exchange) in enumerate(zip(PHASES, row['steps'], strict=True)):
        answers, _, _ = record_sections(bytes.fromhex(exchange['response_hex']))
        require(len(answers) == 1, 'missing single A in prefetch response')
        new = phase == 'replacement'
        address = spec['replacement' if new else 'address']
        ttl = spec['replacement_ttl' if new else 'ttl']
        require(ttl - 1 <= answers[0].ttl <= ttl, f'prefetch lifetime differs in {phase}')
        values[phase] = packet(exchange, dict(spec, address=address, ttl=answers[0].ttl), spec['first_id'] + i, 0)
    return dict(case=spec['case'], replies=values, peer_requests=len(row['upstream']))


def main(directory, path):
    raw = path.read_bytes()
    spec = json.loads(raw)
    runs = []
    processes = set()
    provenance = json.loads((path.parent / 'resolver-sharing-reference.json').read_bytes())['provenance']
    for name in ('a', 'b'):
        header, rows = read_capture(directory / f'reference-{name}.jsonl')
        process = header.pop('process')
        require(type(process) is int and process > 0 and process not in processes, 'prefetch process reused')
        processes.add(process)
        require(same_record(header, provenance), 'prefetch provenance differs')
        row, = rows
        runs.append(normalize(row, spec))
    require(same_record(*runs), 'prefetch observations differ across captures')
    report = dict(input_sha256=hashlib.sha256(raw).hexdigest(), provenance=provenance, trial=runs[0])
    (directory / 'resolver-prefetch-comparison.json').write_text(json.dumps(report, indent=2) + '\n')
    print('Two isolated processes agreed on seven client replies and two peer requests.')


def validate(report, raw, provenance):
    spec = json.loads(raw)
    require(report['input_sha256'] == hashlib.sha256(raw).hexdigest()
            and same_record(report['provenance'], provenance)
            and provenance['observation_ms'] == spec['observation_ms'], 'prefetch capture inputs differ')
    trial = report['trial']
    require(trial['case'] == spec['case'] == 'S05-PREFETCH-001'
            and same_record(trial['peer_requests'], 2) and set(trial['replies']) == set(PHASES),
            'prefetch case, peer count or phase membership differs')
    for index, phase in enumerate(PHASES):
        new = phase == 'replacement'
        address = spec['replacement' if new else 'address']
        ttl = spec['replacement_ttl' if new else 'ttl']
        reply = trial['replies'][phase]
        observed = reply['ttl']
        require(type(observed) is int and ttl - 1 <= observed <= ttl and
                same_record(reply, dict(id=spec['first_id'] + index, answer=address, rcode=0, ttl=observed, ede=[])),
                f'unexpected prefetch reference reply in {phase}')


def compare(candidate):
    folder = Path(__file__).resolve().parents[2] / 'evidence/s05'
    raw = (folder / 'resolver-prefetch-inputs.json').read_bytes()
    spec = json.loads(raw)
    report = json.loads((folder / 'resolver-prefetch-reference.json').read_bytes())
    validate(report, raw, json.loads((folder / 'resolver-sharing-reference.json').read_bytes())['provenance'])
    expected = report['trial']
    require(same_record(candidate['peer_requests'], expected['peer_requests']), 'prefetch peer count differs')
    for phase, (query, reply) in zip(PHASES, candidate['exchanges'], strict=True):
        original = expected['replies'][phase]
        exchange = dict(query_hex=bytes(query).hex(), response_hex=bytes(reply).hex())
        actual = packet(exchange, dict(spec, address=original['answer'], ttl=original['ttl']), original['id'], 0)
        require(same_record(actual, original), f'prefetch wire mismatch in {phase}')


if __name__ == '__main__':
    if len(sys.argv) == 2:
        observed = json.loads(Path(sys.argv[1]).read_bytes())
        compare(observed)
        # Keep each query and ID intact, but replace the pending response's A data too early.
        pending = observed['exchanges'][-2][1]
        replacement = observed['exchanges'][-1][1]
        old = record_sections(bytes(pending))[0][0]
        new = record_sections(bytes(replacement))[0][0]
        pending[old.offset:old.offset + len(old.data)] = new.data
        try:
            compare(observed)
        except ValueError as error:
            require('answer differs' in str(error), f'wrong early publication control failure: {error}')
        else:
            raise ValueError('accepted early cache replacement')
        print('S05-PREFETCH-001 matched seven answers and two peer requests, rejected premature publication.')
    else:
        main(*map(Path, sys.argv[1:]))
