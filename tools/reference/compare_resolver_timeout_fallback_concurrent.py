#!/usr/bin/env python3
"""Check paired original DO=0/DO=1 reads during a held plain retry."""

import argparse
import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import struct
import subprocess

from compare_policy_lists import read_capture, require
from compare_resolver_timeout import peer_query
from policy_report_wire import sections


CONTROLS = (
    'concurrent DO bit removed',
    'concurrent client answer changed',
    'second peer request added',
    'plain retry removed',
    'published answer changed',
    'warm peer request added',
    'loaded assembly digest changed',
    'reference process reused',
)
ROOT = Path(__file__).resolve().parents[2]
SOURCES = (
    'tools/reference/capture_resolver_reply.sh',
    'tools/reference/ResolverReply/ResolverReply.csproj',
    'tools/reference/ResolverReply/Program.cs',
    'tools/reference/ResolverReply/ResolverTimeout.cs',
    'tools/reference/compare_resolver_timeout_fallback_concurrent.py',
    'tools/reference/compare_resolver_timeout.py',
    'tools/reference/compare_policy_lists.py',
    'tools/reference/policy_report_wire.py',
    'evidence/s05/resolver-timeout-fallback-concurrent-inputs.json',
)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def source_identity(runner):
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT,
                                     text=True).strip()
    require(not subprocess.check_output(
        ['git', 'status', '--porcelain', '--untracked-files=all', '--', *SOURCES],
        cwd=ROOT, text=True).strip(), 'concurrent fallback capture source is uncommitted')
    source_sha256 = {name: sha(ROOT / name) for name in SOURCES}
    record = {'source_commit': commit, 'source_sha256': source_sha256,
              'runner_sha256': sha(runner)}
    validate_source(record, require_current=True)
    return record


def validate_source(record, *, require_current=False):
    commit = record['source_commit']
    require(subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                           cwd=ROOT, check=False, capture_output=True).returncode == 0
            and set(record['source_sha256']) == set(SOURCES)
            and len(record['runner_sha256']) == 64,
            'concurrent fallback capture source identity differs')
    for name, expected in record['source_sha256'].items():
        blob = subprocess.run(['git', 'show', f'{commit}:{name}'], cwd=ROOT,
                              capture_output=True, check=False)
        require(blob.returncode == 0 and hashlib.sha256(blob.stdout).hexdigest() == expected
                and (not require_current or sha(ROOT / name) == expected),
                f'concurrent fallback capture source digest differs: {name}')


def typed(exchange, ident, inputs, dnssec_ok):
    question = b''.join(bytes([len(label)]) + label.encode('ascii')
                        for label in inputs['name'].split('.'))
    question += b'\x00' + struct.pack('!HH', 1, 1)
    option = struct.pack('!BHHIH', 0, 41, inputs['udp_limit'],
                         0x8000 if dnssec_ok else 0, 0)
    query = bytes.fromhex(exchange['query_hex'])
    require(query == struct.pack('!6H', ident, 0x0100, 1, 0, 0, 1)
            + question + option, 'concurrent client query or DO bit changed')

    response = bytes.fromhex(exchange['response_hex'])
    answers, authority, additional = sections(response,
                                               answer_owner=inputs['name'])
    require(len(response) >= 12 + len(question)
            and struct.unpack_from('!6H', response) ==
            (ident, 0x8180, 1, 1, 0, 1)
            and response[12:12 + len(question)] == question
            and answers == [(1, inputs['refresh_ttl'],
                             ipaddress.IPv4Address(inputs['new_address']).packed)]
            and authority == [] and additional == [(41, 0, b'')]
            and response.endswith(struct.pack('!BHHIH', 0, 41,
                                              inputs['udp_limit'], 0, 0)),
            'concurrent client answer changed')
    require(type(exchange['elapsed_ms']) is int
            and 0 <= exchange['elapsed_ms'] < inputs['client_timeout_ms'],
            'concurrent client deadline changed')
    return {'id': ident, 'rcode': 0, 'address': inputs['new_address'],
            'ttl': inputs['refresh_ttl'], 'response_do': False}


def normalize(capture, inputs):
    header, rows = capture
    require(len(rows) == 1 and rows[0]['case'] == inputs['case'],
            'missing concurrent timeout-fallback trial')
    require(set(header) == {'process', 'runtime', 'culture', 'assemblies',
                            'upstream_port', 'quiet_window_ms', 'client_timeout_ms',
                            'forwarder_timeout_ms', 'forwarder_retries', 'concurrent'}
            and header['concurrent'] is True and header['culture'] == 'en-US'
            and header['quiet_window_ms'] == inputs['quiet_window_ms']
            and header['client_timeout_ms'] == inputs['client_timeout_ms']
            and header['forwarder_timeout_ms'] == inputs['forwarder_timeout_ms']
            and header['forwarder_retries'] == inputs['forwarder_retries']
            and type(header['upstream_port']) is int
            and 0 < header['upstream_port'] <= 65535,
            'concurrent timeout-fallback provenance changed')
    row = rows[0]
    require(set(row) == {'case', 'first', 'second', 'published', 'warm_do',
                         'warm_plain', 'first_peer', 'while_held_peer', 'warm_peer'},
            'concurrent observation fields changed')
    require(len(row['first_peer']) == 2, 'plain retry removed')
    first_id = peer_query(row['first_peer'][0], inputs, True)
    retry_id = peer_query(row['first_peer'][1], inputs, False)
    require(first_id == retry_id, 'plain retry DNS ID changed')
    require(row['while_held_peer'] == [], 'second peer request added')
    require(row['warm_peer'] == [], 'warm peer request added')
    expected_cache = {'rcode': 0, 'records': [
        {'type': 1, 'ttl': inputs['refresh_ttl']}], 'ede': []}
    require(row['published'] == expected_cache, 'published answer changed')
    replies = {}
    for offset, (phase, dnssec_ok) in enumerate((
            ('first', False), ('second', True), ('warm_do', True),
            ('warm_plain', False))):
        replies[phase] = typed(row[phase], inputs['first_id'] + offset,
                               inputs, dnssec_ok)
    require(row['first']['elapsed_ms'] >= inputs['forwarder_timeout_ms']
            and row['second']['elapsed_ms'] < inputs['forwarder_timeout_ms']
            and row['warm_do']['elapsed_ms'] < inputs['forwarder_timeout_ms']
            and row['warm_plain']['elapsed_ms'] < inputs['forwarder_timeout_ms'],
            'concurrent fallback or warm timing changed')
    provenance = {key: value for key, value in header.items()
                  if key not in ('process', 'upstream_port')}
    return provenance, {'replies': replies, 'published': expected_cache,
                        'first_peer': [{'edns': True}, {'edns': False}],
                        'while_held_peer_queries': 0, 'warm_peer_queries': 0}


def compare(first, second, inputs):
    require(type(first[0]['process']) is int and first[0]['process'] > 0
            and type(second[0]['process']) is int and second[0]['process'] > 0
            and first[0]['process'] != second[0]['process'],
            'reference process reused')
    left = normalize(first, inputs)
    right = normalize(second, inputs)
    require(left == right, 'independent concurrent fallback runs differ')
    return {'provenance': left[0], 'trial': left[1]}


def controls(first, second, inputs):
    mutations = []
    no_do = copy.deepcopy(second)
    wire = bytearray.fromhex(no_do[1][0]['second']['query_hex'])
    wire[-4] &= 0x7f
    no_do[1][0]['second']['query_hex'] = wire.hex()
    mutations.append((no_do, 'client query or DO bit changed'))
    changed_answer = copy.deepcopy(second)
    wire = bytearray.fromhex(changed_answer[1][0]['second']['response_hex'])
    wire[-15] ^= 1
    changed_answer[1][0]['second']['response_hex'] = wire.hex()
    mutations.append((changed_answer, 'client answer changed'))
    extra_peer = copy.deepcopy(second)
    extra_peer[1][0]['while_held_peer'].append(extra_peer[1][0]['first_peer'][0])
    mutations.append((extra_peer, 'second peer request added'))
    no_retry = copy.deepcopy(second)
    no_retry[1][0]['first_peer'].pop()
    mutations.append((no_retry, 'plain retry removed'))
    wrong_cache = copy.deepcopy(second)
    wrong_cache[1][0]['published']['records'][0]['ttl'] -= 1
    mutations.append((wrong_cache, 'published answer changed'))
    warm_peer = copy.deepcopy(second)
    warm_peer[1][0]['warm_peer'].append(warm_peer[1][0]['first_peer'][0])
    mutations.append((warm_peer, 'warm peer request added'))
    wrong_digest = copy.deepcopy(second)
    wrong_digest[0]['assemblies'][0]['sha256'] = '0' * 64
    mutations.append((wrong_digest, 'independent concurrent fallback runs differ'))
    mutations.append((first, 'reference process reused'))
    for label, (bad, expected) in zip(CONTROLS, mutations, strict=True):
        try:
            compare(first, bad, inputs)
        except ValueError as error:
            require(expected in str(error), f'{label} rejected for wrong reason: {error}')
        else:
            raise ValueError(f'concurrent fallback control accepted: {label}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path, nargs='?')
    parser.add_argument('inputs', type=Path, nargs='?')
    parser.add_argument('--source-identity', type=Path, metavar='RUNNER')
    args = parser.parse_args()
    if args.source_identity:
        print(json.dumps(source_identity(args.source_identity), indent=2))
        return
    require(args.run is not None and args.inputs is not None,
            'concurrent fallback comparison needs run and inputs')
    input_bytes = args.inputs.read_bytes()
    inputs = json.loads(input_bytes)
    first, second = [read_capture(args.run / f'reference-{tag}.jsonl')
                     for tag in ('a', 'b')]
    result = compare(first, second, inputs)
    controls(first, second, inputs)
    source = json.loads((args.run / 'source-provenance.json').read_bytes())
    validate_source(source, require_current=True)
    require(source['runner_sha256'] == sha(args.run / 'bin/ResolverReply.dll'),
            'concurrent fallback runner digest differs')
    result['source'] = source
    result['process_ids'] = [first[0]['process'], second[0]['process']]
    result['raw_sha256'] = {
        tag: sha(args.run / f'reference-{tag}.jsonl') for tag in ('a', 'b')
    }
    result['input_sha256'] = hashlib.sha256(input_bytes).hexdigest()
    result['controls_rejected'] = list(CONTROLS)
    (args.run / 'resolver-timeout-fallback-concurrent-comparison.json').write_text(
        json.dumps(result, indent=2) + '\n')
    print(f"Concurrent fallback matched in processes {first[0]['process']} "
          f"and {second[0]['process']}; {len(CONTROLS)} controls rejected")


if __name__ == '__main__':
    main()
