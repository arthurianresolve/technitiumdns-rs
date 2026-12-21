"""Q027: verify original-server observations when a refresh outlives stale eligibility."""

import hashlib
import ipaddress
import json
from pathlib import Path
import struct
import subprocess
import sys

from compare_policy_lists import read_capture, require
from compare_resolver_sharing import question
from compare_resolver_stale import cache_state, packets, stale_state, state
from policy_report_wire import record_sections

ROOT = Path(__file__).resolve().parents[2]
INPUT = 'evidence/s05/resolver-expired-stale-failure-inputs.json'
PROJECT = 'tools/reference/ResolverReply'


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def client_reply(exchange, ident, inputs, port, address=None, ttl=None):
    query = bytes.fromhex(exchange['query_hex'])
    wire = bytes.fromhex(exchange['response_hex'])
    name = question(inputs)
    opt = struct.pack('!BHHIH', 0, 41, inputs['udp_limit'], 0x8000, 0)
    require(query == struct.pack('!6H', ident, 0x0100, 1, 0, 0, 1) + name + opt,
            'DO=1 client query changed')
    failed = address is None
    rcode = 2 if failed else 0
    require(wire.startswith(struct.pack('!6H', ident, 0x8180 | rcode, 1,
                                        int(not failed), 0, 1) + name), 'client header changed')
    answers, _, options = record_sections(wire)
    require([(rr.owner, rr.kind, rr.dns_class, rr.ttl, rr.data) for rr in answers]
            == ([] if failed else [(inputs['name'], 1, 1, ttl, ipaddress.ip_address(address).packed)]),
            'client A answer changed')
    errors = [] if not failed else [
        (22, f"127.0.0.1:{port} returned RCODE=ServerFailure for {inputs['name']}. A IN"),
        (13, f"{inputs['name']}. A IN"),
    ]
    expected_data = b''.join(struct.pack('!HHH', 15, len(text.encode()) + 2, code)
                             + text.encode() for code, text in errors)
    require([(opt.owner, opt.kind, opt.dns_class, opt.ttl, opt.data) for opt in options]
            == [('', 41, inputs['udp_limit'], 0, expected_data)], 'client OPT or EDE changed')
    require(0 <= exchange['elapsed_ms'] < inputs['client_timeout_ms'], 'client missed deadline')
    return {'rcode': rcode, 'answer': address, 'ttl': ttl, 'ede': [code for code, _ in errors]}


def trial(row, spec):
    require(row['case'] == 'S05-FAILURE-001' and row['failure_ttl'] == spec['failure_ttl'],
            'failure-cache configuration changed')
    prime = state('positive', spec['prime_ttl'], spec['old_address'], None)
    stale = stale_state('positive', spec['stale_answer_ttl'], spec)
    require(row['primed'] == cache_state(prime, spec['prime_ttl'])
            and row['before'] == row['at_hold'] == cache_state(stale, spec['prime_ttl'], stale=True)
            and row['at_release'] is None and row['reply_before_release'] is False,
            'refresh no longer spans stale expiry')
    failed_cache = {'rcode': 2, 'records': [], 'ede': [22, 13]}
    require(row['after'] == row['after_stale'] == failed_cache
            and row['entries'] == [{'kind': 'FailureCache', 'original_ttl': spec['failure_ttl'],
                                    'reset': False}], 'published failure state changed')
    peer = [packets(exchange, None, spec) for exchange in row['peer']]
    require(all(exchange['source'] == '127.0.0.1' for exchange in row['peer'])
            and peer == [prime, state('servfail', 0, None, None),
                         state('positive', spec['refresh_ttl'], spec['new_address'], None)],
            'upstream work changed')
    port = row['peer_port']
    require(type(port) is int and 0 < port <= 65535, 'missing controlled peer port')
    replies = {}
    phases = [('prime', spec['old_address'], spec['prime_ttl']),
              ('first', None, None), ('repeat', None, None),
              ('recovered', spec['new_address'], spec['refresh_ttl']),
              ('warm', spec['new_address'], spec['refresh_ttl'])]
    for ident, (phase, address, ttl) in enumerate(phases, start=spec['first_id']):
        replies[phase] = client_reply(row[phase], ident, spec, port, address, ttl)
    return {'case': row['case'], 'replies': replies, 'peer': peer,
            'cache_at_hold': row['at_hold'], 'cache_at_release': row['at_release'],
            'cache_after_failure': row['after'], 'entries_after_failure': row['entries']}


def compare(run):
    spec = json.loads((ROOT / INPUT).read_bytes())
    # This reviewed original-server fixture uses the same three assemblies.
    previous = json.loads((ROOT / 'evidence/s05/resolver-failure-reference.json').read_bytes())
    provenance = previous['provenance']
    paths = [run / f'reference-{label}.jsonl' for label in ('a', 'b')]
    observations, pids = [], []
    for path in paths:
        header, rows = read_capture(path)
        require(len(rows) == 1 and header['quiet_window_ms'] == spec['quiet_window_ms']
                and all(header[k] == provenance[k] for k in ('runtime', 'culture', 'assemblies')),
                'original runtime, assemblies or capture shape changed')
        pid = header['process']
        require(type(pid) is int and pid > 0 and pid not in pids, 'reference process reused')
        pids.append(pid)
        observations.append(trial(rows[0], spec))
    require(observations[0] == observations[1], 'independent failure observations differ')
    commit = (run / 'source-commit').read_text().strip()
    tree = subprocess.check_output(['git', 'rev-parse', f'{commit}:{PROJECT}'],
                                   cwd=ROOT, text=True).strip()
    return {'source_commit': commit, 'runner_tree': tree, 'input_sha256': digest(ROOT / INPUT),
            'runner_sha256': digest(run / 'bin/ResolverReply.dll'),
            'runs': [{'pid': pid, 'raw_sha256': digest(path)} for pid, path in zip(pids, paths)],
            'assemblies': provenance['assemblies'], 'runtime': provenance['runtime'],
            'culture': provenance['culture'], 'observation': observations[0]}


if __name__ == '__main__':
    directory = Path(sys.argv[1])
    result = compare(directory)
    (directory / 'comparison.json').write_text(json.dumps(result, indent=2) + '\n')
    print(f"Verified two S05-FAILURE-001 captures in {directory}")
