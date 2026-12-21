"""Compare the pinned server's cold and warm explicit ECS replies over DoT and DoH/2."""

import argparse
import copy
import hashlib
import json
from pathlib import Path
import struct
import subprocess

from compare_policy_lists import read_capture, require
from compare_resolver_ecs import validate_provenance
from compare_resolver_ecs_cap_wire import packet
from compare_resolver_ecs_unsolicited import endpoint
from compare_resolver_ecs_unsolicited_tcp import require_dot
from compare_resolver_ecs_unsolicited_doh2 import require_doh


ROOT = Path(__file__).resolve().parents[2]
PROJECT = 'tools/reference/ResolverReply'


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def observation(capture, spec, doh):
    header, trials = capture
    validate_provenance(header, spec, 'DnsServer UDP/DoH Forwarder' if doh else 'DnsServer UDP/DoT Forwarder')
    require(header['peer_observer_control'] is True and header['ecs_enabled'] is True
            and header['forwarder_peer'] == '127.0.0.11:53011'
            and header['observation_ms'] == spec['observation_ms'], 'encrypted ECS capture setup differs')
    trial, = trials
    if doh:
        require_doh(trial)
        transport = {'http': trial['http']}
    else:
        require_dot(trial)
        transport = {'tls_names': trial['tls_names']}
    cold, warm = trial['rows']
    require(trial['case'] == spec['case'] and trial['peer_requests'] == 1
            and cold['peer_requests'] == 1 and warm['peer_requests'] == 0
            and not warm['peers'], 'cold or warm peer count differs')
    require(cold['client'] == warm['client'], 'client socket changed')
    endpoint(cold['client'], '127.0.0.31', normalized=False)
    clients = []
    for index, row in enumerate((cold, warm)):
        address = spec['client_addresses'][index]
        ident = spec['first_id'] + index
        require(row['id'] == ident, 'client ID differs')
        result = packet(row['query_hex'], row['response_hex'],
                        dict(spec, client_address=address, answer=spec['scoped_answer']),
                        ident, 32, spec['ecs_source'] if index == 0 else 32, spec['ecs_scope'])
        clients.append(result)
    peer, = cold['peers']
    endpoint(peer['requester'], '127.0.0.1', normalized=False)
    require(peer['scoped'] is True, 'expected scoped peer reply')
    ident, = struct.unpack_from('!H', bytes.fromhex(peer['query_hex']))
    packet(peer['query_hex'], peer['response_hex'],
           dict(spec, client_address=spec['ecs_address'], answer=spec['scoped_answer']),
           ident, spec['ecs_source'], spec['ecs_source'], spec['ecs_scope'], peer=True)
    require(trial['cache_lookup'] == dict(address=spec['scoped_answer'], ttl=spec['ttl'],
                                          ecs_source=32, ecs_scope=spec['ecs_scope']),
            'direct original warm cache state differs')
    return dict(clients=clients, cache=trial['cache_lookup'], **transport,
                peer_requests=[cold['peer_requests'], warm['peer_requests']],
                upstream_source=spec['ecs_source'], upstream_address=spec['ecs_address'],
                upstream_opt_flags=0, upstream_udp_payload=spec['udp_limit'])


def reject_controls(capture, spec, doh):
    controls = [
        ((('http', 0, 'path'), '/wrong', 'DoH request differs') if doh else
         (('tls_names',), ['wrong.example'], 'DoT handshake differs')),
        (('peer_requests',), 2, 'peer count differs'),
        (('cache_lookup', 'ecs_scope'), 32, 'warm cache state differs'),
        (('rows', 1, 'response_hex'), capture[1][0]['rows'][1]['response_hex'][:-2] + '00',
         'client ECS differs'),
        (('rows', 0, 'peers', 0, 'query_hex'),
         capture[1][0]['rows'][0]['peers'][0]['query_hex'][:-2] + '01', 'peer ECS query differs'),
    ]
    for keys, value, reason in controls:
        changed = copy.deepcopy(capture)
        row = changed[1][0]
        for key in keys[:-1]:
            row = row[key]
        row[keys[-1]] = value
        try:
            observation(changed, spec, doh)
        except ValueError as error:
            require(reason in str(error), f'control rejected for another reason: {error}')
        else:
            raise ValueError(f'accepted changed encrypted ECS capture: {keys}')


def compare(directory, inputs, doh=False):
    spec = json.loads(inputs.read_bytes())
    runs = [read_capture(directory / f'reference-{label}.jsonl') for label in ('a', 'b')]
    pids = [run[0]['process'] for run in runs]
    require(all(type(pid) is int and pid > 0 for pid in pids) and pids[0] != pids[1],
            'expected two independent original processes')
    results = [observation(run, spec, doh) for run in runs]
    reject_controls(runs[1], spec, doh)
    provenance = [{key: value for key, value in run[0].items() if key != 'process'} for run in runs]
    require(results[0] == results[1] and provenance[0] == provenance[1],
            'original processes differ')
    commit = (directory / 'source-commit').read_text().strip()
    return dict(case=spec['case'], source_commit=commit, process_ids=pids,
                runner_tree=subprocess.check_output(['git', 'rev-parse', f'{commit}:{PROJECT}'],
                                                    cwd=ROOT, text=True).strip(),
                runner_sha256=digest(directory / 'bin/ResolverReply.dll'),
                input_sha256=digest(inputs), provenance=provenance[0], observation=results[0])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('inputs', type=Path)
    parser.add_argument('--doh', action='store_true')
    args = parser.parse_args()
    report = compare(args.directory, args.inputs, args.doh)
    (args.directory / 'comparison.json').write_text(json.dumps(report, indent=2) + '\n')
    print(f"Checked capped ECS in original processes {report['process_ids']}")
