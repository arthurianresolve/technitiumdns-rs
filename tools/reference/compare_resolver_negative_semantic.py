#!/usr/bin/env python3
"""Compare pinned-server replies to correctly signed but false denial proofs."""

import argparse
import copy
import hashlib
import json
from pathlib import Path

from compare_policy_lists import require
from compare_resolver_negative_proof import packet
from compare_resolver_validation import read_trials, same_record
from compare_resolver_validation_dual_signature import expected_assemblies
from policy_report_wire import record_sections


CONTROLS = (
    'wire AD changed', 'authority observation removed',
    'NODATA bitmap changed', 'NXDOMAIN interval changed',
    'peer observation removed', 'loaded assembly digest changed',
    'reused process',
)


def input_matrix(inputs):
    require(inputs['case'] == 'S05-VALIDATION-002'
            and inputs['zone'] == '' and inputs['peer'] == '127.0.0.12:8854'
            and inputs['record_authorities'] is True
            and [(r['scenario'], r.get('name', inputs['name']), r['validation'])
                 for r in inputs['trials']] == [
                     ('wrong_nodata_bitmap', 'lab.example.com', True),
                     ('wrong_nxdomain_interval', 'absent.lab.example.com', True)]
            and [(r['phase'], r['cd']) for r in inputs['queries']] == [
                ('cold', False), ('warm', False),
                ('checking_disabled', True), ('checked_after_cd', False)],
            'signed semantic-denial input matrix changed')


def expected_reply(scenario, name, phase, reply):
    nxdomain = scenario == 'wrong_nxdomain_interval'
    visible = phase in ('cold', 'checking_disabled')
    rcode = (3 if nxdomain else 0) if visible else 2
    ad = phase == 'cold'
    cd = phase == 'checking_disabled'
    proof = ([{'owner': 'lab.example.com',
               'next': ('a' if nxdomain else 'ns') + '.lab.example.com',
               'types': [2, 6, 46, 47, 48] if nxdomain else [1, 2, 6, 46, 47, 48]}]
             if visible else [])
    expected = {
        'rcode': rcode, 'ad': ad, 'cd': cd, 'answers': [],
        'authority': ([{'name': 'lab.example.com', 'type': kind, 'ttl': 60}
                       for kind in (6, 46, 47, 46)] if visible else []),
        'signatures': ([{'covered': 6, 'algorithm': 15},
                        {'covered': 47, 'algorithm': 15}] if visible else []),
        'nsec': proof,
        'ede': [{'code': 12, 'text': 'Attack detected! Missing non-existence proof '
                 + ('(NX Domain)' if nxdomain else '(No Data)')
                 + f' for {name}. A IN'}],
        'peer_queries': 8,
    }
    require(all(same_record(reply[key], value) for key, value in expected.items()),
            f'{scenario} {phase} original outcome changed')


def expected_peer(peer, name):
    chain = [(name + '.', 1), ('.', 48), ('com.', 43), ('com.', 48),
             ('example.com.', 43), ('example.com.', 48),
             ('lab.example.com.', 43), ('lab.example.com.', 48)]
    require([(r['name'], r['type']) for r in peer] == chain
            and all(r['source'] == '127.0.0.1' and r['rd'] is True
                    and r['do'] is r['cd'] is True for r in peer),
            'signed semantic-denial peer trace changed')


def compare(first, second, inputs):
    input_matrix(inputs)
    processes = set()
    provenance = None
    runs = []
    for captures in (first, second):
        require(len(captures) == 2, 'signed semantic-denial trial count changed')
        trials = []
        for ((header, rows), peer), trial in zip(captures, inputs['trials'], strict=True):
            process = header['process']
            require(type(process) is int and process > 0 and process not in processes,
                    'signed semantic-denial capture reused process')
            processes.add(process)
            loaded = {record['identity'].split(', ', 1)[0]: record['sha256']
                      for record in header['assemblies']}
            require(len(header['assemblies']) == 4
                    and loaded == expected_assemblies(inputs),
                    'signed semantic-denial loaded assembly digest differs')
            observed = {field: header[field]
                        for field in ('assemblies', 'culture', 'observation_ms')}
            if provenance is None:
                provenance = observed
            require(observed == provenance and observed['culture'] == 'en-US'
                    and observed['observation_ms'] == inputs['observation_ms']
                    and (header['scenario'], header['validation']) ==
                    (trial['scenario'], True) and len(rows) == 4,
                    'signed semantic-denial provenance or trial changed')
            name = trial.get('name', inputs['name'])
            replies = [packet(row, query, index, inputs, trial)
                       for index, (row, query)
                       in enumerate(zip(rows, inputs['queries'], strict=True))]
            for reply in replies:
                expected_reply(trial['scenario'], name, reply['phase'], reply)
            expected_peer(peer, name)
            require(replies[-1]['peer_queries'] == len(peer),
                    'signed semantic-denial peer count changed')
            trials.append({'scenario': trial['scenario'], 'name': name,
                           'replies': replies, 'peer': peer})
        runs.append(trials)
    require(same_record(runs[0], runs[1]),
            'signed semantic-denial independent observations differ')
    return {'provenance': provenance, 'trials': runs[0]}


def negative_controls(first, second, inputs):
    bad_ad = copy.deepcopy(second)
    wire = bytearray.fromhex(bad_ad[0][0][1][0]['response_hex'])
    wire[3] ^= 0x20
    bad_ad[0][0][1][0]['response_hex'] = wire.hex()
    bad_authority = copy.deepcopy(second)
    bad_authority[0][0][1][0]['authority'].pop()
    bad_bitmap = copy.deepcopy(second)
    wire = bytearray.fromhex(bad_bitmap[0][0][1][0]['response_hex'])
    nsec = next(r for r in record_sections(wire)[1] if r.kind == 47)
    octet = nsec.offset + len(nsec.data) - 7
    require(wire[octet] == 0x62, 'signed semantic-denial bitmap control changed')
    wire[octet] &= ~0x40
    bad_bitmap[0][0][1][0]['response_hex'] = wire.hex()
    bad_interval = copy.deepcopy(second)
    wire = bytearray.fromhex(bad_interval[1][0][1][0]['response_hex'])
    nsec = next(r for r in record_sections(wire)[1] if r.kind == 47)
    require(wire[nsec.offset:nsec.offset + 2] == b'\x01a',
            'signed semantic-denial interval control changed')
    wire[nsec.offset + 1] = ord('z')
    bad_interval[1][0][1][0]['response_hex'] = wire.hex()
    bad_peer = copy.deepcopy(second)
    bad_peer[0][1].pop()
    bad_digest = copy.deepcopy(second)
    bad_digest[0][0][0]['assemblies'][0]['sha256'] = '0' * 64
    faults = (
        (bad_ad, 'header observation differs'),
        (bad_authority, 'authority observation differs'),
        (bad_bitmap, 'owner or type bitmap differs'),
        (bad_interval, 'signed NXDOMAIN interval did not contradict'),
        (bad_peer, 'peer trace changed'),
        (bad_digest, 'loaded assembly digest differs'),
        (first, 'reused process'),
    )
    for label, (bad, expected) in zip(CONTROLS, faults, strict=True):
        try:
            compare(first, bad, inputs)
        except ValueError as error:
            require(expected in str(error), f'{label} rejected for the wrong reason: {error}')
        else:
            raise ValueError(f'signed semantic-denial control accepted: {label}')


def validate_reference(inputs, report):
    input_matrix(inputs)
    require(report['controls_rejected'] == list(CONTROLS)
            and len(report['trials']) == 2,
            'signed semantic-denial frozen report changed')
    loaded = {r['identity'].split(', ', 1)[0]: r['sha256']
              for r in report['provenance']['assemblies']}
    require(len(loaded) == 4 and loaded == expected_assemblies(inputs)
            and report['provenance']['culture'] == 'en-US'
            and report['provenance']['observation_ms'] == inputs['observation_ms'],
            'signed semantic-denial frozen provenance changed')
    for trial, expected in zip(report['trials'], inputs['trials'], strict=True):
        name = expected.get('name', inputs['name'])
        require(trial['scenario'] == expected['scenario'] and trial['name'] == name
                and len(trial['replies']) == 4,
                'signed semantic-denial frozen trial changed')
        for index, (reply, query) in enumerate(zip(
                trial['replies'], inputs['queries'], strict=True)):
            require(reply['id'] == inputs['first_id'] + index
                    and reply['phase'] == query['phase'],
                    'signed semantic-denial frozen reply identity changed')
            expected_reply(expected['scenario'], name, query['phase'], reply)
        expected_peer(trial['peer'], name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path)
    parser.add_argument('inputs', type=Path)
    args = parser.parse_args()
    input_bytes = args.inputs.read_bytes()
    inputs = json.loads(input_bytes)
    runs = read_trials(args.run, inputs)
    report = compare(*runs, inputs)
    negative_controls(*runs, inputs)
    report['input_sha256'] = hashlib.sha256(input_bytes).hexdigest()
    report['controls_rejected'] = list(CONTROLS)
    (args.run / 'resolver-negative-semantic-comparison.json').write_text(
        json.dumps(report, indent=2) + '\n')
    print('2 signed semantic-denial trials agreed; 7 controls rejected')


if __name__ == '__main__':
    main()
