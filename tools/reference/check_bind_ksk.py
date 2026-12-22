#!/usr/bin/env python3
"""Replay an ML-DSA-44 KSK rollover from BIND through a persistent Rust daemon."""

import argparse
import base64
from contextlib import contextmanager
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import struct
import subprocess
import sys
import tempfile
import time

from check_bind_ipv6_forwarding import service
from check_bind_parent_ds import ROOT, sha256, tcp_exchange, wait_port
from check_mtl_dot import build_fixture_daemon
from check_mtl_forks import wire_name
from check_powerdns_authority import ask, summary
from compare_policy_lists import require
from policy_report_wire import record_sections
from replay_native_stale_referral import require_isolated_namespace
from runtime_source import capture_runtime_source, validate_runtime_source


PEER = ('127.0.0.12', 18553)
SOURCE = '127.0.0.22'
PERSISTENT = ('127.0.0.1', 15354)
FRESH = ('127.0.0.1', 15355)
ZONE = 'rollover.'
LEAF = 'www.' + ZONE
ADDRESS = '192.0.2.18'
TTL = 2
FAILURE_TTL = 4
PHASES = (
    ('initial', ('old',), ('old',), ('old',)),
    ('prepublish', ('old',), ('old', 'new'), ('old', 'new')),
    ('both-ds', ('old', 'new'), ('old', 'new'), ('old', 'new')),
    ('cutover', ('new',), ('old', 'new'), ('old', 'new')),
    ('retired-signature', ('new',), ('old', 'new'), ('old',)),
    ('replacement', ('new',), ('new',), ('new',)),
)
TOOLS = ('named', 'dnssec-keygen', 'dnssec-signzone', 'dnssec-verify')
QUERY = re.compile(r'#\d+ \(.*?\): query: (\S+) IN (\S+) (\S+)')


def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT, text=True).strip()


def key_tag(key):
    total = sum(byte << (8 if i % 2 == 0 else 0) for i, byte in enumerate(key))
    return (total + (total >> 16)) & 0xffff


def child_ds(key):
    digest = hashlib.sha256(wire_name(ZONE) + key).digest()
    return key_tag(key).to_bytes(2, 'big') + b'\x12\x02' + digest


def generate_zones(folder, binaries):
    def run(tool, *args):
        return subprocess.check_output([binaries[tool], *args], cwd=folder, text=True, timeout=15)

    def generate(algorithm, name, *, ksk=False):
        args = ('-f', 'KSK') if ksk else ()
        keyfile = run('dnssec-keygen', '-q', '-a', algorithm, *args, name).strip()
        line, = [line for line in (folder / f'{keyfile}.key').read_text().splitlines()
                 if not line.startswith(';')]
        fields = line.split('DNSKEY', 1)[1].split()
        flags, protocol, alg = map(int, fields[:3])
        wire = flags.to_bytes(2, 'big') + bytes([protocol, alg]) + base64.b64decode(''.join(fields[3:]), validate=True)
        return keyfile, line + '\n', wire

    def sign(name, serial, body, keys, signers, zsk):
        output = folder / f'{name}{serial}.signed'
        unsigned = folder / 'unsigned.zone'
        nameserver = 'ns.root.' if name == '.' else f'ns.{name}'
        unsigned.write_text(f'$TTL {TTL}\n{name} IN SOA {nameserver} hostmaster.{ZONE} '
                            f'{serial} 60 60 3600 {TTL}\n' + body + ''.join(k[1] for k in keys))
        flags = ['-x']
        for key in signers:
            flags.extend(('-k', key[0]))
        run('dnssec-signzone', '-n', '1', '-a', '-o', name, '-f', output, *flags, unsigned, zsk[0])
        run('dnssec-verify', '-o', name, output)

    root = generate('ED25519', '.', ksk=True)
    root_zsk = generate('ED25519', '.')
    keys = {'old': generate('MLDSA44', ZONE, ksk=True),
            'new': generate('MLDSA44', ZONE, ksk=True),
            'zsk': generate('MLDSA44', ZONE)}
    for serial, (_, ds, published, signers) in enumerate(PHASES, 1):
        delegation = f'{ZONE} IN NS ns.{ZONE}\nns.{ZONE} IN A {PEER[0]}\n'
        records = f'. IN NS ns.root.\nns.root. IN A {PEER[0]}\n' + delegation
        for role in ds:
            value = child_ds(keys[role][2])
            records += f'{ZONE} IN DS {key_tag(keys[role][2])} 18 2 {value[4:].hex()}\n'
        sign('.', serial, records, [root, root_zsk], [root], root_zsk)
        sign(ZONE, serial, delegation + f'{LEAF} IN A {ADDRESS}\n',
             [keys[role] for role in (*published, 'zsk')], [keys[role] for role in signers], keys['zsk'])
    return root[2][4:], {role: key[2].hex() for role, key in keys.items()}


def replace_zone(source, target):
    temporary = target.with_suffix('.next')
    temporary.write_bytes(source.read_bytes())
    temporary.replace(target)


def rrset(wire, owner, kind):
    records = [rr for rr in record_sections(wire)[0] if rr.kind == kind]
    require(records and all(rr.owner == owner.rstrip('.') and rr.dns_class == 1
                            and rr.ttl == TTL for rr in records), 'BIND RRset owner, class or TTL differs')
    return records


def serial(name, ident):
    if name == '.':
        # A root question is encoded by a single terminating label.
        question = b'\0\0\x06\0\x01'
        packet = struct.pack('!6H', ident, 0, 1, 0, 0, 0) + question
        wire = tcp_exchange(PEER, packet)
        rid, flags, count = struct.unpack_from('!3H', wire)
        require(rid == ident and flags & 0x8400 == 0x8400 and count == 1
                and wire[12:17] == question, 'root SOA control correlation differs')
    else:
        wire = ask(PEER, name, 6, ident)
    if summary(wire)['rcode'] != 0:
        return None
    soa, = rrset(wire, name, 6)
    return int.from_bytes(soa.data[-20:-16], 'big')


def authority_read():
    ds = ask(PEER, ZONE, 43, 61)
    keys = ask(PEER, ZONE, 48, 62)
    leaf = ask(PEER, LEAF, 1, 63)
    for wire in (ds, keys, leaf):
        reply = summary(wire)
        require(reply['aa'] and not reply['tc'] and reply['rcode'] == 0, 'BIND authority control differs')
    return dict(ds=sorted(rr.data.hex() for rr in rrset(ds, ZONE, 43)),
                keys=sorted(rr.data.hex() for rr in rrset(keys, ZONE, 48)),
                sigs=summary(keys)['signatures'], leaf=summary(leaf))


def resolver_queries(log):
    rows = []
    for line in log.read_text().splitlines():
        if f'{SOURCE}#' in line and ': query:' in line:
            match = QUERY.search(line)
            require(match is not None, f'unrecognized BIND query line: {line}')
            name, kind, options = match.groups()
            require('T' in options, 'configured TCP resolver sent a non-TCP query')
            rows.append([name, kind])
    return rows


@contextmanager
def resolver(daemon, folder, endpoint):
    command = [daemon, '--resolver-config', 'resolver.json', '--admin-listen', '127.0.0.1:0',
               '--dns-listen', f'{endpoint[0]}:{endpoint[1]}']
    with service(command, folder, folder / f'resolver-{endpoint[1]}.log', os.environ) as process:
        wait_port(endpoint, process)
        require(Path(f'/proc/{process.pid}/exe').samefile(daemon), 'resolver executable differs')
        yield process


def trial(folder, tools, daemon, anchor):
    require_isolated_namespace()
    subprocess.run(['ip', 'addr', 'add', PEER[0] + '/32', 'dev', 'lo'], check=True)
    config = {'views': [{'clients': '127.0.0.0/8', 'require_pq_dnssec': True,
                        'default': {'mode': 'tcp', 'address': f'{PEER[0]}:{PEER[1]}',
                                    'source': SOURCE, 'validate': True, 'fixture_key': list(anchor)}}],
              'limits': {'failure_secs': FAILURE_TTL, 'stale_secs': 0, 'prefetch_trigger': 0}}
    (folder / 'resolver.json').write_text(json.dumps(config))
    (folder / 'named.conf').write_text(f'''
options {{
    directory "{folder}";
    listen-on port {PEER[1]} {{ {PEER[0]}; }};
    listen-on-v6 {{ none; }};
    recursion no;
    dnssec-validation no;
    querylog yes;
    pid-file "{folder}/named.pid";
    session-keyfile "{folder}/session.key";
}};
controls {{}};
zone "." {{ type primary; file "parent.zone"; }};
zone "{ZONE}" {{ type primary; file "child.zone"; }};
''')
    log = folder / 'named.log'

    def publish(index):
        replace_zone(folder / f'.{index}.signed', folder / 'parent.zone')
        replace_zone(folder / f'{ZONE}{index}.signed', folder / 'child.zone')

    publish(1)
    phases = []
    with service([tools['named'], '-c', 'named.conf', '-g', '-n', '1'],
                 folder, log, os.environ) as bind, resolver(daemon, folder, PERSISTENT) as warm:
        wait_port(PEER, bind)
        require(Path(f'/proc/{bind.pid}/exe').samefile(tools['named']), 'BIND executable differs')
        start = time.monotonic()
        pids = [bind.pid, warm.pid]

        def read(endpoint, ident):
            before = len(resolver_queries(log))
            wire = ask(endpoint, LEAF, 1, ident)
            stamp = round((time.monotonic() - start) * 1000)
            return dict(client=summary(wire), queries=resolver_queries(log)[before:], ms=stamp)

        for index, (phase, *_unused) in enumerate(PHASES, 1):
            if index != 1:
                publish(index)
                bind.send_signal(signal.SIGHUP)
            deadline = time.monotonic() + 5
            while (serial('.', 59), serial(ZONE, 60)) != (index, index):
                require(bind.poll() is None and time.monotonic() < deadline, 'BIND did not reload both serials')
                time.sleep(0.03)
            observed = authority_read()
            fresh = None
            if phase == 'replacement':
                during_backoff = read(PERSISTENT, index * 10)
                with resolver(daemon, folder, FRESH) as peer:
                    pids.append(peer.pid)
                    fresh = read(FRESH, index * 10 + 3)
            else:
                during_backoff = None
            if phases:
                prior = phases[-1]['warm']['ms'] / 1000 + start
                wait = (FAILURE_TTL if phase == 'replacement' else TTL) + 0.1
                time.sleep(max(0, prior + wait - time.monotonic()))
            cold = read(PERSISTENT, index * 10 + 1)
            cached = read(PERSISTENT, index * 10 + 2)
            if phase == 'both-ds':
                with resolver(daemon, folder, FRESH) as peer:
                    pids.append(peer.pid)
                    fresh = read(FRESH, index * 10 + 3)
            phases.append(dict(phase=phase, serial=index, authority=observed, cold=cold,
                               warm=cached, fresh=fresh, during_backoff=during_backoff))
    return dict(namespace=os.readlink('/proc/self/ns/net'), processes=pids, phases=phases)


def verify_trial(result, keys):
    tags = {role: key_tag(key) for role, key in keys.items()}
    require(len(set(tags.values())) == 3, 'fixture key tags collide')
    previous = None
    for index, (row, (phase, ds, published, signers)) in enumerate(zip(result['phases'], PHASES, strict=True), 1):
        authority = row['authority']
        require(row['phase'] == phase and row['serial'] == index
                and authority['ds'] == sorted(child_ds(keys[role]).hex() for role in ds)
                and authority['keys'] == sorted(keys[role].hex() for role in (*published, 'zsk'))
                and sorted(sig['tag'] for sig in authority['sigs']) == sorted(tags[role] for role in signers)
                and all((sig['covered'], sig['alg'], sig['size']) == (48, 18, 2420)
                        for sig in authority['sigs']), f'{phase} BIND publication differs')
        leaf = authority['leaf']
        require(leaf['aa'] is True and leaf['addresses'] == [ADDRESS]
                and [(sig['covered'], sig['alg'], sig['tag'], sig['size']) for sig in leaf['signatures']]
                == [(1, 18, tags['zsk'], 2420)], f'{phase} BIND leaf differs')

        def read(label, record, *, bogus=False, upstream=False):
            reply = record['client']
            require(reply['rcode'] == (2 if bogus else 0) and reply['ad'] is not bogus
                    and not reply['tc'] and not reply['aa'] and not reply['cd']
                    and reply['ede'] == ([6] if bogus else [])
                    and reply['addresses'] == ([] if bogus else [ADDRESS])
                    and reply['signatures'] == ([] if bogus else leaf['signatures']),
                    f'{phase}/{label} validation result differs: {reply}')
            queries = {tuple(query) for query in record['queries']}
            require({(LEAF[:-1], 'A'), (ZONE[:-1], 'DNSKEY'), (ZONE[:-1], 'DS')} <= queries
                    if upstream else not queries, f'{phase}/{label} peer work differs: {queries}')
            require(type(record['ms']) is int and record['ms'] >= 0, 'invalid monotonic timestamp')

        bogus = phase == 'retired-signature'
        read('cold', row['cold'], bogus=bogus, upstream=True)
        read('warm', row['warm'], bogus=bogus)
        require(row['cold']['ms'] <= row['warm']['ms'], 'warm read precedes cold read')
        if previous is not None:
            wait = FAILURE_TTL if phase == 'replacement' else TTL
            require(row['cold']['ms'] >= previous['warm']['ms'] + wait * 1000,
                    'phase read preceded prior expiry')
        if phase in ('both-ds', 'replacement'):
            read('fresh', row['fresh'], upstream=True)
        else:
            require(row['fresh'] is None, 'unexpected fresh resolver control')
        if phase == 'replacement':
            read('before failure expiry', row['during_backoff'], bogus=True)
            require(previous['warm']['ms'] <= row['during_backoff']['ms']
                    <= row['fresh']['ms'] < previous['cold']['ms'] + FAILURE_TTL * 1000
                    <= row['cold']['ms'],
                    'failure backoff control order differs')
        else:
            require(row['during_backoff'] is None, 'unexpected failure backoff control')
        previous = row


def verify(record):
    commit = record['source_commit']
    require(re.fullmatch('[a-f0-9]{40}', commit) and record['runtime_source'] is not None
            and subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'],
                               cwd=ROOT, check=False).returncode == 0,
            'rollover runtime revision differs')
    validate_runtime_source(record['runtime_source'], ROOT, commit, require_current=False)
    require(record['case'] == 'S05-PQ-DNSSEC-001'
            and record['harness'] == git('rev-parse', f"{commit}:tools/reference")
            and set(record['binary_sha256']) == {*TOOLS, 'tdnsd'}
            and all(re.fullmatch('[a-f0-9]{64}', value) for value in record['binary_sha256'].values()),
            'rollover evidence identity differs')
    keys = {role: bytes.fromhex(wire) for role, wire in record['public_keys'].items()}
    require(keys.keys() == {'old', 'new', 'zsk'} and all(
        len(key) == 1316 and key[:4] == (b'\x01\x00' if role == 'zsk' else b'\x01\x01') + b'\x03\x12'
        for role, key in keys.items()), 'fixture DNSKEY roles differ')
    require(len(record['runs']) == 2, 'expected independent resolver runs')
    pids = []
    namespaces = set()
    for result in record['runs']:
        require(len(result['processes']) == 4, 'rollover process count differs')
        require(re.fullmatch(r'net:\[\d+\]', result['namespace'])
                and result['namespace'] not in namespaces, 'rollover network namespace reused')
        namespaces.add(result['namespace'])
        pids.extend(result['processes'])
        verify_trial(result, keys)
    require(len(set(pids)) == 8 and all(type(pid) is int and pid > 0 for pid in pids),
            'reused or invalid rollover process ID')


def verify_record(record):
    verify(record)

    def reject(expected, mutate):
        broken = copy.deepcopy(record)
        mutate(broken)
        try:
            verify(broken)
        except ValueError as error:
            require(expected in str(error), f'rollover control rejected for wrong reason: {error}')
        else:
            raise ValueError(f'rollover control unexpectedly passed: {expected}')

    def change_at(phase, mutate):
        def mutate_phase(bad):
            trial = bad['runs'][0]
            row = next(row for row in trial['phases'] if row['phase'] == phase)
            mutate(row)
        return mutate_phase

    reject('cutover BIND publication differs', change_at('cutover', lambda row: row['authority']['ds'].clear()))
    reject('retired-signature/cold validation result differs',
           change_at('retired-signature', lambda row: row['cold']['client'].update(ad=True)))
    reject('initial/warm peer work differs',
           change_at('initial', lambda row: row['warm']['queries'].append([LEAF[:-1], 'A'])))
    reject('replacement/before failure expiry validation result differs',
           change_at('replacement', lambda row: row['during_backoff']['client'].update(rcode=0)))
    reject('reused or invalid rollover process ID',
           lambda bad: bad['runs'][1]['processes'].__setitem__(0, bad['runs'][0]['processes'][0]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--bind-build', type=Path)
    mode.add_argument('--verify', type=Path)
    parser.add_argument('--trial', type=Path, help=argparse.SUPPRESS)
    parser.add_argument('--daemon', type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.verify:
        verify_record(json.loads(args.verify.read_bytes()))
        return
    tools = {name: args.bind_build.resolve() / name for name in TOOLS}
    if args.trial:
        anchor = (args.trial / 'root-anchor.public').read_bytes()
        print(json.dumps(trial(args.trial, tools, args.daemon, anchor)))
        return
    require(not git('status', '--porcelain', '--untracked-files=all', '--', 'tools/reference'),
            'commit the rollover replay tools before measuring')
    commit = git('rev-parse', 'HEAD')
    runtime = capture_runtime_source(ROOT, commit)
    daemon = build_fixture_daemon()
    binaries = {name: sha256(path) for name, path in dict(tools, tdnsd=daemon).items()}
    storage = ROOT / '.reference/mldsa-ksk-runs'
    storage.mkdir(parents=True, exist_ok=True)
    runs = []
    with tempfile.TemporaryDirectory(prefix='bind.', dir=storage) as temp:
        folder = Path(temp)
        anchor, keys = generate_zones(folder, tools)
        (folder / 'root-anchor.public').write_bytes(anchor)
        env = dict(os.environ, TDNS_STALE_PARENT_NETNS=os.readlink('/proc/self/ns/net'))
        for _ in range(2):
            output = subprocess.check_output(
                ['unshare', '--user', '--map-root-user', '--net', '--', sys.executable, '-B',
                 str(Path(__file__).resolve()), '--bind-build', str(args.bind_build.resolve()),
                 '--trial', str(folder), '--daemon', str(daemon)],
                env=env, text=True, timeout=60)
            runs.append(json.loads(output))
    require(binaries == {name: sha256(path) for name, path in dict(tools, tdnsd=daemon).items()},
            'rollover executable changed during capture')
    require(runtime == capture_runtime_source(ROOT, commit), 'runtime source changed during capture')
    record = dict(case='S05-PQ-DNSSEC-001', source_commit=commit, runtime_source=runtime,
                  harness=git('rev-parse', f'{commit}:tools/reference'), binary_sha256=binaries,
                  bind_version=subprocess.check_output([tools['named'], '-v'], text=True).strip(),
                  public_keys=keys, runs=runs)
    verify_record(record)
    print(json.dumps(record, indent=2))


if __name__ == '__main__':
    main()
