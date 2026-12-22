#!/usr/bin/env python3
"""S05-NEG-MINIMIZED-001: real root-to-leaf negative replies, including minimized NS."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import socket
import struct
import subprocess

from compare_policy_lists import require
from policy_report_wire import record_sections
from replay_daemon_dnssec import authority, observations
from replay_native_stale_referral import require_isolated_namespace
from replay_resolver_service import question
from runtime_source import capture_runtime_source


ROOT = Path(__file__).resolve().parents[2]
WORKLOADS = ('signed', 'altered_signature', 'nodata', 'bad_denial', 'nxdomain', 'bad_nxdomain') + tuple(
    f'dnssec_algorithm_{algorithm}{suffix}'
    for algorithm in (18, 19)
    for suffix in ('', '_invalid', '_nodata', '_bad_denial', '_nxdomain', '_bad_nxdomain'))


def sha(path):
    with Path(path).open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def expected(workload, validate, cd, do):
    negative = workload.endswith(('nodata', 'denial', 'nxdomain'))
    invalid = workload == 'altered_signature' or workload.endswith(('invalid', 'bad_denial', 'bad_nxdomain'))
    bogus = validate and invalid and not cd
    code = 2 if bogus else 3 if workload.endswith('nxdomain') else 0
    return code, validate and not invalid and do, [] if bogus or negative else [1, 46] if do else [1]


def exchange(client, name, ident, cd, do):
    query = struct.pack('!6H', ident, 0x110 if cd else 0x100, 1, 0, 0, 1) + question({'name': name})
    query += struct.pack('!BHHIH', 0, 41, 1232, 0x8000 if do else 0, 0)
    client.send(query)
    wire = client.recv(65535)
    require(len(wire) >= 12 and wire[:2] == query[:2], 'iterative negative client identity changed')
    flags = struct.unpack_from('!H', wire, 2)[0]
    tcp = bool(flags & 0x200)
    if tcp:
        with socket.create_connection(client.getpeername(), timeout=4) as stream:
            stream.sendall(struct.pack('!H', len(query)) + query)
            size = stream.recv(2, socket.MSG_WAITALL)
            require(len(size) == 2, 'iterative negative TCP length missing')
            wire = stream.recv(struct.unpack('!H', size)[0], socket.MSG_WAITALL)
        require(len(wire) >= 12 and wire[:2] == query[:2], 'iterative negative TCP identity changed')
        flags = struct.unpack_from('!H', wire, 2)[0]
        require(not flags & 0x200, 'iterative negative TCP reply remains truncated')
    answers, auth, extra = record_sections(wire)
    require(len(extra) == 1 and extra[0].kind == 41, 'iterative negative OPT changed')
    return dict(rcode=flags & 15, ad=bool(flags & 32), cd=bool(flags & 16),
                answers=[row.kind for row in answers], authority=[row.kind for row in auth], tcp=tcp)


def trial(workload, validate, binary):
    name = 'absent.lab.example.com' if workload.endswith('nxdomain') else 'lab.example.com'
    phases = []
    with authority('iterative', workload, validate) as (client, root, peer):
        children = Path(f'/proc/self/task/{os.getpid()}/children').read_text().split()
        daemons = [int(pid) for pid in children if os.path.samefile(f'/proc/{pid}/exe', binary)]
        require(len(daemons) == 1 and daemons[0] != peer.pid, 'iterative daemon identity missing')
        previous = 0
        for index, (phase, cd, do) in enumerate((
            ('cold', False, True), ('warm', False, True), ('cd', True, True),
            ('checked-after-cd', False, True), ('no-do', False, False),
        )):
            result = exchange(client, name, 59000 + index, cd, do)
            code, ad, answers = expected(workload, validate, cd, do)
            require((result['rcode'], result['ad'], result['answers'], result['cd'])
                    == (code, ad, answers, cd), f'{workload}/{validate}/{phase}: {result}')
            if not answers and code != 2:
                require(6 in result['authority'], 'iterative denial lost its covering SOA')
            trace = observations(root)
            require(peer.poll() is None and trace, 'iterative peer observer failed')
            require(all(row['source'] == '127.0.0.22' and row['rd'] is False
                        and row['ecs'] is False for row in trace),
                    'iterative negative source, RD or ECS changed')
            if phase in ('warm', 'checked-after-cd', 'no-do'):
                require(len(trace) == previous, 'iterative negative warm read repeated authority work')
            if workload.endswith('nxdomain'):
                require(any(row['name'] == name + '.' and row['type'] == 2 for row in trace)
                        and not any(row['name'] == name + '.' and row['type'] == 1 for row in trace),
                        'NXDOMAIN regression did not come from minimized NS lookup')
            phases.append(dict(phase=phase, peer_queries=len(trace), **result))
            previous = len(trace)
        return dict(workload=workload, validate=validate, daemon_pid=daemons[0],
                    peer_pid=peer.pid, phases=phases)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('daemon', type=Path)
    parser.add_argument('peer', type=Path)
    parser.add_argument('parent_netns')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    os.environ['TDNS_STALE_PARENT_NETNS'] = args.parent_netns
    require_isolated_namespace()
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    runtime = capture_runtime_source(ROOT, commit)
    tools = ('tools/reference', 'tools/resolver-spike')
    require(not subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=all',
                                        '--', *tools], cwd=ROOT, text=True).strip(),
            'commit iterative negative replay sources before capturing')
    record = dict(schema=1, case='S05-NEG-MINIMIZED-001', source_commit=commit, runtime_source=runtime,
                  runner_pid=os.getpid(), namespace=os.readlink('/proc/self/ns/net'),
                  parent_namespace=args.parent_netns,
                  tools_trees={path: subprocess.check_output(['git', 'rev-parse', f'{commit}:{path}'],
                      cwd=ROOT, text=True).strip() for path in tools},
                  daemon_sha256=sha(args.daemon), peer_sha256=sha(args.peer), cases=[])
    for workload in WORKLOADS:
        for validate in (False, True):
            record['cases'].append(trial(workload, validate, args.daemon))
            print(workload, validate, 'passed', flush=True)
    require(len(record['cases']) == 36, 'iterative negative matrix incomplete')
    ids = [row[key] for row in record['cases'] for key in ('daemon_pid', 'peer_pid')]
    require(len(set(ids)) == 72 and record['runner_pid'] not in ids, 'iterative process reused')
    require(sha(args.daemon) == record['daemon_sha256'] and sha(args.peer) == record['peer_sha256'],
            'iterative negative executable changed during capture')
    args.output.write_text(json.dumps(record, indent=2) + '\n')


if __name__ == '__main__':
    main()
