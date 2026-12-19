"""S06. Freeze paired original observations or check Rust against the frozen set."""
import argparse
import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import struct

from compare_policy_lists import require
from policy_report_wire import read_name, record_sections
from replay_authority import ADDRESSES, CASES, FIRST_ID, QUIET_MS, query

ROOT = Path(__file__).resolve().parents[2]
FROZEN = ROOT / 'evidence/s06/authority-reference.json'
DIGEST = '42d5e052227423a3afee42c352523ba4950fd34572b7a2f55dcc43e5cb20d509'
TYPES = {1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 28: 'AAAA', 43: 'DS'}
FIELDS = ('id', 'case_id', 'question', 'rd', 'flags', 'answer', 'authority', 'additional', 'peers')


def rr(wire, record):
    """Expand compressed names, preserving owner, class, TTL, section and order."""
    kind = record.kind
    if kind == 41:
        require(not record.owner and record.ttl == 0 and not record.data, 'unexpected OPT details')
        return f'OPT {record.dns_class}'
    require(record.dns_class == 1, 'non-IN record')
    if kind in (43, 54, 61440, 65003):
        return f'{record.owner}. {record.ttl} IN TYPE{kind} {record.data.hex()}'
    if kind in (1, 28):
        ip = ipaddress.ip_address(record.data)
        require(ip.version == (4 if kind == 1 else 6), 'wrong address family')
        data = str(ip)
    else:
        require(kind in (2, 5, 6, 12), 'unexpected RR type')
        name, offset = read_name(wire, record.offset)
        data = name + '.'
        if kind == 6:
            mailbox, offset = read_name(wire, offset)
            require(offset + 20 <= len(wire), 'truncated SOA')
            numbers = struct.unpack_from('!5I', wire, offset)
            data += f' {mailbox}. ' + ' '.join(map(str, numbers))
            offset += 20
        require(offset == record.offset + len(record.data), 'unexpected RDLENGTH')
    return f'{record.owner}. {record.ttl} IN {TYPES[kind]} {data}'


def response(row, name, kind, flags, *, edns=True, dnssec_ok=False):
    request = bytes.fromhex(row['query_hex'])
    wire = bytes.fromhex(row['response_hex'])
    require(len(request) >= 12 and len(wire) >= 12, 'short exchange')
    ident = int.from_bytes(request[:2], 'big')
    require(request == query(ident, name, kind, flags, edns=edns,
                             dnssec_ok=dnssec_ok), f'{ident} input drift')
    reply, bits, questions = struct.unpack_from('!3H', wire)
    require(reply == ident and bits & 0x8000 and questions == 1, f'{ident} uncorrelated reply')
    owner, end = read_name(wire, 12)
    require(owner == name and wire[end:end + 4] == struct.pack('!HH', kind, 1),
            f'{ident} reply question drift')
    sections = [[rr(wire, item) for item in section] for section in record_sections(wire)]
    return [f'{bits:04x}', *sections]


def normalize(rows, original):
    require(len(rows) == len(CASES), 'incomplete authority observations')
    result = []
    for ident, (row, (case, name, kind, flags)) in enumerate(zip(rows, CASES), FIRST_ID):
        require((row['id'], row['case_id']) == (ident, case)
                and bytes.fromhex(row['query_hex'])[:2] == ident.to_bytes(2, 'big'),
                f'{ident} case order or identity drift')
        bits, answer, authority, additional = response(row, name, kind, flags)
        peers = []
        for exchange in row['upstream']:
            peer = exchange['peer']
            require(peer in ADDRESSES and kind == 1 and flags == 0x100, f'{ident} unexpected peer')
            # Peer transaction IDs are random. Check correlation before omitting them.
            require(response(exchange, name, kind, flags, dnssec_ok=not original) ==
                    ['8180', [f'{name}. 60 IN A {ADDRESSES[peer]}'], [], []],
                    f'{ident} peer reply drift')
            peers.append(peer)
        entry = dict(id=ident, case_id=case, question=f'{name}. IN {TYPES[kind]}', rd=bool(flags),
                     flags=bits, answer=answer, authority=authority, additional=additional, peers=peers)
        if original:
            require(row['dispatch_ids'] in ([], [ident]), f'{ident} dispatch drift')
            entry.update(dispatch=len(row['dispatch_ids']), cache_before=row['cache_before'],
                         cache_after=row['cache_after'])
        result.append(entry)
    return result


def read_rows(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def provenance(project='Authority'):
    approved = json.loads((ROOT / 'evidence/s04/core-wire-reference.json').read_bytes())['provenance']
    assemblies = [dict(assembly=a['identity'], digest=a['sha256']) for a in approved['assemblies']
                  if a['identity'].split(',')[0] in
                  ('DnsServerCore', 'TechnitiumLibrary.Net', 'DnsServerCore.ApplicationCommon')]
    require(len(assemblies) == 3, 'missing authority assembly identities')
    if project == 'NativeRoutes':
        forwarding = json.loads((ROOT / 'evidence/s04/forwarding-reference.json').read_bytes())['provenance']
        app, = [a for a in forwarding['assemblies'] if a['identity'].startswith('AdvancedForwardingApp,')]
        assemblies.append(dict(assembly=app['identity'], digest=app['sha256']))
    source = ROOT / 'tools/reference' / project
    files = {f.name: hashlib.sha256(f.read_bytes()).hexdigest() for f in
             (*sorted(source.glob('*.cs')), source / f'{project}.csproj', source / 'packages.lock.json')}
    header = dict(runtime=approved['runtime'])
    if project in ('Authority', 'NativeRoutes', 'Referral'):
        header['quiet_ms'] = QUIET_MS
    return dict(**header, assemblies=assemblies, harness_sha256=files)


def paired(directory, project, decode):
    meta = provenance(project)
    observations = []
    processes = []
    count = len(meta['assemblies'])
    for label in ('a', 'b'):
        rows = read_rows(directory / f'reference-{label}.jsonl')
        require(len(rows) > count + 1 and rows[:count] == meta['assemblies'], 'capture header drift')
        header = rows[count]
        pid = header.pop('process', None)
        require(type(pid) is int and pid > 0, 'missing process identifier')
        require(header == {k: v for k, v in meta.items() if k in ('runtime', 'quiet_ms')},
                'runtime or observation window drift')
        processes.append(pid)
        observations.append(decode(rows[count + 1:]))
    require(processes[0] != processes[1], 'same reference process')
    require(observations[0] == observations[1], 'original runs disagree')
    return dict(provenance=meta, runs=2, cases=observations[0])


def write_review(directory, report):
    with (directory / 'review.json').open('x') as out:
        json.dump(report, out, indent=2)
        out.write('\n')
    print(f'Paired observations written for review in {directory}/review.json')


def observe(directory):
    report = paired(directory, 'Authority', lambda rows: normalize(rows, True))
    check_original(report)
    write_review(directory, report)


def check_original(report):
    require(report['provenance'] == provenance() and report['runs'] == 2, 'reference origin drift')
    cases = report['cases']
    require(len(cases) == len(CASES), 'missing authority case')
    for ident, (row, (case, name, kind, flags)) in enumerate(zip(cases, CASES), FIRST_ID):
        require((row['id'], row['case_id'], row['question'], row['rd']) ==
                (ident, case, f'{name}. IN {TYPES[kind]}', bool(flags)), f'{ident} changed trial')
        require(row['additional'][-1:] == ['OPT 1232'], f'{ident} OPT drift')
        require(row['dispatch'] == int(ident in (41001, 41002, 41013, 41014, 41015)),
                f'{ident} resolver entry drift')
        expected = {41001: 'default', 41013: 'native', 41015: 'default'}.get(ident)
        require(row['peers'] == ([expected] if expected else []), f'{ident} route drift')
        cache = ADDRESSES['native' if ident in (41013, 41014) else 'default']
        require(row['cache_before'] == (cache if ident in (41002, 41014) else None)
                and row['cache_after'] == (cache if row['dispatch'] else None), f'{ident} cache drift')
    for row in cases[:4]:
        local = row['id'] >= 41003
        address = '192.0.2.2' if local else ADDRESSES['default']
        require(row['flags'] == ('8580' if local else '8180')
                and row['answer'] == [f'host.lab.example.com. 60 IN A {address}'], 'Q011 outcome drift')


def match(expected, actual):
    require(len(actual) == len(expected), 'missing authority reply')
    for original, rust in zip(expected, actual):
        for key in FIELDS:
            require(original[key] == rust[key],
                    f"{original['id']} {key}: expected {original[key]!r}, got {rust[key]!r}")


def verify():
    data = FROZEN.read_bytes()
    require(hashlib.sha256(data).hexdigest() == DIGEST, 'S06 authority evidence changed')
    report = json.loads(data)
    check_original(report)
    expected = report['cases']
    # Preserve the three observed pre-change differences as negative controls.
    for index, key, value in ((2, 'flags', '8180'), (2, 'answer', expected[0]['answer']),
                              (2, 'peers', ['default']), (12, 'peers', ['default']),
                              (9, 'additional', ['OPT 1232']), (10, 'flags', '8080'),
                              (20, 'flags', '8480')):
        candidate = copy.deepcopy(expected)
        candidate[index][key] = value
        try:
            match(expected, candidate)
        except ValueError:
            continue
        raise ValueError(f'authority control accepted: {index} {key}')
    return expected


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['capture', 'compare'])
    parser.add_argument('path', type=Path)
    args = parser.parse_args()
    if args.mode == 'capture':
        observe(args.path)
    else:
        match(verify(), normalize(read_rows(args.path), False))
        print(f'{len(CASES)} S06 client replies and peer observations matched the pinned original.')
