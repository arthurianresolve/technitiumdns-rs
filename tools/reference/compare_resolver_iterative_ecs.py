#!/usr/bin/env python3
"""Review the original iterative unsolicited-ECS path, independently of Rust replies."""

import copy
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

from compare_policy_lists import require
from compare_resolver_iterative import expected_peer
from compare_resolver_validation import packet, read_trials, same_record
from policy_report_wire import read_name, record_sections


ECS = bytes.fromhex('0008000700011818c63364')
EDE_ZERO = bytes.fromhex('000f00020000')
CONTROLS = (
    'client AD', 'client answer', 'client ECS', 'client source',
    'peer response ECS', 'peer leaf', 'loaded assembly', 'reused process',
    'direct cache address', 'direct cache TTL',
)
SOURCES = (
    'tools/reference/capture_resolver_iterative.sh',
    'tools/reference/compare_resolver_iterative_ecs.py',
    'tools/reference/ResolverValidation/Program.cs',
    'tools/resolver-spike/src/validation_trials/reference_peer.rs',
    'evidence/s05/resolver-iterative-unsolicited-ecs-inputs.json',
)


def validate_inputs(inputs):
    require(inputs['case'] == 'S05-ECS-001' and inputs['iterative'] is True
            and inputs['name'] == 'lab.example.com'
            and inputs['address'] == '192.0.2.1'
            and inputs['root'] == '192.0.2.12'
            and inputs['udp_limit'] == 1232
            and inputs['first_id'] == 49500
            and inputs['observation_ms'] == 50
            and inputs['trials'] == [
                {'scenario': scenario, 'validation': validation}
                for validation in (False, True)
                for scenario in ('signed', 'unsolicited_ecs')]
            and inputs['queries'] == [
                {'phase': 'cold', 'cd': False, 'client_source': '127.0.0.31'},
                {'phase': 'warm', 'cd': False, 'client_source': '127.0.0.32'}],
            'iterative ECS fixture identity changed')


def client_options(wire, expected):
    _, _, additional = record_sections(wire)
    require(len(additional) == 1 and additional[0].kind == 41
            and additional[0].data == expected,
            'client ECS or other EDNS option changed')


def peer_response(row, validating):
    wire = bytes.fromhex(row['response_hex'])
    ident, flags, questions, _, _, _ = struct.unpack_from('!6H', wire)
    name, end = read_name(wire, 12)
    answers, authorities, additional = record_sections(wire)
    require(type(row['request_id']) is int
            and 0 <= row['request_id'] <= 65535
            and ident == row['request_id']
            and flags & 0x8000 and flags & 0x0400 and flags & 15 == 0
            and questions == 1 and name == 'lab.example.com'
            and wire[end:end + 4] == b'\x00\x01\x00\x01'
            and [r.kind for r in answers] == ([1, 46] if validating else [1])
            and answers[0].data == bytes([192, 0, 2, 1])
            and not authorities and len(additional) == 1
            and additional[0].kind == 41 and additional[0].data == ECS,
            'peer serialized response ECS, ID, question or leaf RRset changed')
    return {'family': 1, 'source': 24, 'scope': 24,
            'address': '198.51.100.0'}


def normalize(trials, inputs):
    require(len(trials) == 4, 'iterative ECS trial count changed')
    output = []
    for (header, rows), peer in trials:
        trial = {'scenario': header['scenario'], 'validation': header['validation']}
        position = len(output)
        require(same_record(trial, inputs['trials'][position])
                and len(rows) == 2,
                'iterative ECS trial order or client observations changed')
        validating = trial['validation']
        anomalous = trial['scenario'] == 'unsolicited_ecs'
        baseline = expected_peer(trial, inputs)
        require(len(peer) == len(baseline), 'iterative peer count changed')
        normalized_peer = []
        response_ecs = None
        for index, (row, expected) in enumerate(zip(peer, baseline, strict=True)):
            normalized = {key: row[key] for key in expected}
            require(same_record(normalized, expected)
                    and ('request_id' in row) is anomalous
                    and ('response_hex' in row) is (anomalous and index == len(peer) - (2 if validating else 1)),
                    f'iterative peer path, source, flags or response observer changed: {row}')
            if row.get('response_hex') is not None:
                response_ecs = peer_response(row, validating)
            normalized_peer.append(normalized)
        require((response_ecs is not None) is anomalous,
                'unsolicited leaf response wire was not observed')
        normalized_rows = []
        for offset, (row, query) in enumerate(zip(rows, inputs['queries'], strict=True)):
            require(row.get('client_source') == query['client_source'],
                    'bound client source changed')
            request = bytes.fromhex(row['query_hex'])
            response = bytes.fromhex(row['response_hex'])
            client_options(request, b'')
            options = b'' if anomalous or offset == 1 else EDE_ZERO
            client_options(response, options)
            observed = packet(row, query, offset, inputs, reply_do=validating)
            expected = {
                'id': inputs['first_id'] + offset,
                'phase': query['phase'],
                'rcode': 0, 'ad': validating, 'cd': False,
                'answers': [1, 46] if validating else [1],
                'addresses': [inputs['address']],
                'signatures': [{'type_covered': 1, 'algorithm': 15}] if validating else [],
                'ede': [] if anomalous or offset == 1 else [{'code': 0, 'text': ''}],
                'peer_queries': len(peer),
            }
            require(same_record(observed, expected),
                    f'iterative original client outcome changed: {trial} {query["phase"]}')
            cache = row['cache_lookup']
            require(cache['hit'] is True and cache['address'] == inputs['address']
                    and type(cache['ttl']) is int and cache['ttl'] == 60
                    and cache['ecs_source'] is None and cache['ecs_scope'] is None
                    and type(cache['answer_types']) is list
                    and 1 in cache['answer_types'],
                    f'iterative original direct cache lookup changed: {trial} {query["phase"]}')
            normalized_rows.append(dict(observed, client_source=row['client_source'],
                                        client_ecs=None,
                                        cache_lookup={key: cache[key] for key in (
                                            'hit', 'address', 'ttl', 'ecs_source', 'ecs_scope',
                                            'answer_types')}))
        output.append(dict(trial, replies=normalized_rows,
                           peer=normalized_peer, peer_response_ecs=response_ecs))
    return output


def compare(first, second, inputs, expected_provenance):
    processes = set()
    for trial in (*first, *second):
        header = trial[0][0]
        process = header['process']
        require(type(process) is int and process > 0 and process not in processes,
                'iterative capture reused a process')
        processes.add(process)
        observed = {key: header[key] for key in ('culture', 'observation_ms', 'assemblies')}
        require(same_record(observed, expected_provenance),
                'loaded assembly, culture or capture profile changed')
    first_rows = normalize(first, inputs)
    second_rows = normalize(second, inputs)
    require(same_record(first_rows, second_rows),
            'independent iterative original process results differ')
    return first_rows


def reject_controls(first, second, inputs, provenance):
    def mutated(index, change, reason):
        candidate = copy.deepcopy(second)
        change(candidate)
        try:
            compare(first, candidate, inputs, provenance)
        except ValueError as error:
            require(reason in str(error), f'{CONTROLS[index]} rejected for wrong reason: {error}')
            return CONTROLS[index]
        raise ValueError(f'negative control accepted: {CONTROLS[index]}')

    def flip_wire(candidate, trial, phase, offset, mask):
        row = candidate[trial][0][1][phase]
        wire = bytearray.fromhex(row['response_hex'])
        wire[offset] ^= mask
        row['response_hex'] = wire.hex()

    results = []
    results.append(mutated(0, lambda c: flip_wire(c, 1, 0, 3, 0x20),
                           'header observation differs'))

    def corrupt_answer(candidate):
        wire = bytes.fromhex(candidate[1][0][1][0]['response_hex'])
        address = bytes([192, 0, 2, 1])
        position = wire.find(address)
        require(position >= 0, 'client answer control missing its original address')
        flip_wire(candidate, 1, 0, position, 1)
    results.append(mutated(1, corrupt_answer, 'unexpected resolver validation answer address'))

    def add_client_ecs(candidate):
        row = candidate[1][0][1][1]
        wire = bytearray.fromhex(row['response_hex'])
        wire[-2:] = len(ECS).to_bytes(2, 'big')
        wire.extend(ECS)
        row['response_hex'] = wire.hex()
    results.append(mutated(2, add_client_ecs, 'client ECS or other EDNS option changed'))
    results.append(mutated(3, lambda c: c[1][0][1][1].__setitem__('client_source', '127.0.0.31'),
                           'bound client source changed'))

    def corrupt_peer_ecs(candidate):
        row = candidate[3][1][-2]
        require(ECS.hex() in row['response_hex'], 'peer ECS control missing original option')
        row['response_hex'] = row['response_hex'].replace(ECS.hex(), ECS.hex()[:-2] + '65')
    results.append(mutated(4, corrupt_peer_ecs, 'peer serialized response ECS'))
    results.append(mutated(5, lambda c: c[1][1].pop(-1), 'iterative peer count changed'))
    results.append(mutated(6, lambda c: c[0][0][0]['assemblies'][0].__setitem__('sha256', '0' * 64),
                           'loaded assembly'))
    results.append(mutated(7, lambda c: c[0][0][0].__setitem__('process', first[0][0][0]['process']),
                           'reused a process'))
    results.append(mutated(8, lambda c: c[1][0][1][1]['cache_lookup'].__setitem__(
        'address', '192.0.2.99'), 'iterative original direct cache lookup changed'))
    results.append(mutated(9, lambda c: c[1][0][1][1]['cache_lookup'].__setitem__(
        'ttl', 0), 'iterative original direct cache lookup changed'))
    return results


def validate_reference(report, inputs, raw, root, baseline_provenance, *, require_current=True):
    validate_inputs(inputs)
    require(report['case'] == inputs['case']
            and report['input_sha256'] == hashlib.sha256(raw).hexdigest()
            and same_record(report['provenance'], baseline_provenance)
            and report['controls_rejected'] == list(CONTROLS),
            'iterative ECS report identity, assembly provenance or controls changed')
    build = report['fixture_build']
    require(len(build['source_commit']) == 40
            and bytes.fromhex(build['source_commit'])
            and build['input_sha256'] == report['input_sha256']
            and build['dotnet_sdk'] == '10.0.405'
            and build['technitium_library_commit'] == 'e977ca5c56e0eda080b17fcd6eb4291c108be7db'
            and build['dns_server_commit'] == '9c16176002f17d88a255180d2668169411dc39e7'
            and set(build['source_sha256']) == set(SOURCES)
            and all(len(build[key]) == 64 and bytes.fromhex(build[key])
                    for key in ('peer_executable_sha256', 'runner_dll_sha256')),
            'iterative ECS fixture build changed')
    commit = build['source_commit']
    require(subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                           cwd=root, capture_output=True, check=False).returncode == 0,
            'iterative ECS fixture source commit is not an ancestor')
    for path, digest in build['source_sha256'].items():
        blob = subprocess.run(['git', 'show', f'{commit}:{path}'], cwd=root,
                              capture_output=True, check=False)
        require(blob.returncode == 0
                and hashlib.sha256(blob.stdout).hexdigest() == digest
                and (not require_current or
                     hashlib.sha256((root / path).read_bytes()).hexdigest() == digest),
                f'iterative ECS committed source differs: {path}')
    require(len(report['trials']) == len(inputs['trials']),
            'iterative ECS report trial count changed')
    for index, (row, trial) in enumerate(zip(report['trials'], inputs['trials'], strict=True)):
        peer = expected_peer(trial, inputs)
        validating = trial['validation']
        anomalous = trial['scenario'] == 'unsolicited_ecs'
        replies = []
        for offset, query in enumerate(inputs['queries']):
            replies.append({
                'id': inputs['first_id'] + offset,
                'phase': query['phase'], 'rcode': 0, 'ad': validating, 'cd': False,
                'answers': [1, 46] if validating else [1],
                'ede': [] if anomalous or offset else [{'code': 0, 'text': ''}],
                'peer_queries': len(peer), 'addresses': [inputs['address']],
                'signatures': [{'type_covered': 1, 'algorithm': 15}] if validating else [],
                'client_source': query['client_source'], 'client_ecs': None,
                'cache_lookup': {
                    'hit': True, 'address': inputs['address'], 'ttl': 60,
                    'ecs_source': None, 'ecs_scope': None,
                    'answer_types': [1, 46] if validating else [1],
                },
            })
        expected = dict(trial, replies=replies, peer=peer,
                        peer_response_ecs={'family': 1, 'source': 24, 'scope': 24,
                                           'address': '198.51.100.0'} if anomalous else None)
        require(same_record(row, expected),
                f'iterative ECS normalized original outcome changed in trial {index}')


def main(directory, path):
    raw = path.read_bytes()
    inputs = json.loads(raw)
    validate_inputs(inputs)
    runs = read_trials(directory, inputs)
    provenance = json.loads((path.parent / 'resolver-validation-reference.json').read_bytes())['provenance']
    rows = compare(*runs, inputs, provenance)
    controls = reject_controls(*runs, inputs, provenance)
    build = json.loads((directory / 'provenance.json').read_bytes())
    require(build['input_sha256'] == hashlib.sha256(raw).hexdigest(),
            'iterative input digest differs from build provenance')
    result = dict(case=inputs['case'], input_sha256=build['input_sha256'],
                  provenance=provenance, fixture_build=build,
                  trials=rows, controls_rejected=controls)
    validate_reference(result, inputs, raw, path.parents[2], provenance)
    (directory / 'resolver-iterative-unsolicited-ecs-comparison.json').write_text(
        json.dumps(result, indent=2) + '\n')
    print('Four paired original trials agreed across eight fresh processes; '
          'all ten iterative ECS controls rejected.')


if __name__ == '__main__':
    main(Path(sys.argv[1]), Path(sys.argv[2]))
