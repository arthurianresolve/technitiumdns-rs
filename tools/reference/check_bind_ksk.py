#!/usr/bin/env python3
"""Replay an ML-DSA-44 KSK rollover from BIND through a persistent Rust daemon."""

import argparse
import base64
from contextlib import ExitStack, contextmanager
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

from check_bind_ipv6_forwarding import HOST, HYBRID, service, tls_control
from check_bind_parent_ds import ROOT, sha256, tcp_exchange, wait_port
from check_mtl_dot import build_fixture_daemon
from check_mtl_forks import wire_name
from check_powerdns_authority import ask, summary
from compare_policy_lists import require
from policy_report_wire import record_sections
from replay_daemon_dnssec import certificates
from replay_native_stale_referral import require_isolated_namespace
from runtime_source import capture_runtime_source, validate_runtime_source


PEER = ('127.0.0.12', 18553)
ENCRYPTED_PEER = (PEER[0], 18554)
SOURCE = '127.0.0.22'
VIEWS = {'ordinary': ('127.0.0.31', '127.0.0.23'), 'strict': ('127.0.0.32', SOURCE)}
PERSISTENT = ('127.0.0.1', 15354)
FRESH = ('127.0.0.1', 15355)
ZONE = 'rollover.'
LEAF = 'www.' + ZONE
DENIALS = {'nxdomain': ('absent.' + ZONE, 1, 3), 'nodata': (LEAF, 28, 0)}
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
TRANSPORTS = ('tls', 'https')
MIXED_SCHEDULE = (('tls', 'ordinary'), ('https', 'strict'), ('tls', 'strict'), ('https', 'ordinary'))
NSEC_PROFILE = 'encrypted-denial'
NSEC3_PROFILE = 'encrypted-nsec3'
MIXED_PROFILE = 'encrypted-nsec3-mixed-views'
NSEC3_PARAMS = b'\x01\x00\x00\x00\x00'
QUERY = re.compile(r'(\S+)#\d+ \(.*?\): query: (\S+) IN (\S+) (\S+) \(([^)]+)\)')


def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT, text=True).strip()


def key_tag(key):
    total = sum(byte << (8 if i % 2 == 0 else 0) for i, byte in enumerate(key))
    return (total + (total >> 16)) & 0xffff


def child_ds(key):
    digest = hashlib.sha256(wire_name(ZONE) + key).digest()
    return key_tag(key).to_bytes(2, 'big') + b'\x12\x02' + digest


def generate_zones(folder, binaries, *, nsec3=False):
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
        if nsec3 and name == ZONE:
            flags.extend(('-3', '-', '-H', '0'))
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


def denial_summary(wire, *, nsec3):
    reply = summary(wire)
    if nsec3:
        _, authority, _ = record_sections(wire)
        reply['nsec3'] = sorted([rr.owner, rr.data.hex(), rr.ttl] for rr in authority if rr.kind == 50)
    return reply


def authority_read(*, encrypted, nsec3):
    ds = ask(PEER, ZONE, 43, 61)
    keys = ask(PEER, ZONE, 48, 62)
    leaf = ask(PEER, LEAF, 1, 63)
    for wire in (ds, keys, leaf):
        reply = summary(wire)
        require(reply['aa'] and not reply['tc'] and reply['rcode'] == 0, 'BIND authority control differs')
    result = dict(ds=sorted(rr.data.hex() for rr in rrset(ds, ZONE, 43)),
                  keys=sorted(rr.data.hex() for rr in rrset(keys, ZONE, 48)),
                  sigs=summary(keys)['signatures'], leaf=summary(leaf))
    if encrypted:
        result['denials'] = {
            label: denial_summary(ask(PEER, name, kind, ident), nsec3=nsec3)
            for ident, (label, (name, kind, _)) in enumerate(DENIALS.items(), 64)
        }
    return result


def resolver_queries(log, endpoint, sources):
    rows = []
    for line in log.read_text().splitlines():
        if ': query:' in line and any(f' {source}#' in line for source in sources):
            match = QUERY.search(line)
            require(match is not None, f'unrecognized BIND query line: {line}')
            source, name, kind, options, listener = match.groups()
            require(source in sources and 'T' in options and listener == f'{endpoint[0]}#{endpoint[1]}',
                    f'unexpected BIND transport or listener: {line}')
            rows.append([source, name, kind])
    return rows


@contextmanager
def resolver(daemon, folder, endpoint, env, *, encrypted):
    command = [daemon, '--resolver-config', 'resolver.json', '--admin-listen', '127.0.0.1:0',
               '--dns-listen', f'{endpoint[0]}:{endpoint[1]}']
    if encrypted:
        command.append('--tls-require-hybrid')
    with service(command, folder, folder / f'resolver-{endpoint[1]}.log', env) as process:
        wait_port(endpoint, process)
        require(Path(f'/proc/{process.pid}/exe').samefile(daemon), 'resolver executable differs')
        yield process


def finish_ms(read):
    return max(value['ms'] for value in (read, *read.get('denials', {}).values()))


def trial(folder, tools, daemon, anchor, transport, *, nsec3, first_view=None):
    require_isolated_namespace()
    subprocess.run(['ip', 'addr', 'add', PEER[0] + '/32', 'dev', 'lo'], check=True)
    encrypted = transport in TRANSPORTS
    upstream = ENCRYPTED_PEER if encrypted else PEER
    endpoint = f'{upstream[0]}:{upstream[1]}'
    route = dict(mode=transport, address=endpoint, source=SOURCE,
                 validate=True, fixture_key=list(anchor))
    tls_config = extra_listener = ''
    env = bind_env = os.environ
    if encrypted:
        route['tls_name'] = HOST
        env = certificates(folder)
        subprocess.run(['openssl', 'x509', '-inform', 'DER', '-in', 'cert.der', '-out', 'cert.pem'],
                       cwd=folder, check=True)
        openssl_config = folder / 'openssl.cnf'
        openssl_config.write_text(
            'openssl_conf = init\n[init]\nssl_conf = config\n[config]\nsystem_default = tls\n'
            f'[tls]\nGroups = {HYBRID}\n')
        bind_env = dict(env, OPENSSL_CONF=str(openssl_config))
        tls_config = (f'tls local-tls {{ cert-file "{folder}/cert.pem"; '
                      f'key-file "{folder}/leaf.key"; protocols {{ TLSv1.3; }}; }};')
        http = ' http default' if transport == 'https' else ''
        extra_listener = f'listen-on port {upstream[1]} tls local-tls{http} {{ {upstream[0]}; }};'
    view_order = ((first_view, 'strict' if first_view == 'ordinary' else 'ordinary')
                  if first_view else ('strict',))
    sources = {VIEWS[view][1] for view in view_order}
    config = {'views': [dict(clients=VIEWS[view][0] + '/32' if first_view else '127.0.0.0/8',
                             require_pq_dnssec=view == 'strict',
                             default=dict(route, source=VIEWS[view][1])) for view in view_order],
              'limits': {'failure_secs': FAILURE_TTL, 'stale_secs': 0, 'prefetch_trigger': 0}}
    (folder / 'resolver.json').write_text(json.dumps(config))
    (folder / 'named.conf').write_text(f'''{tls_config}
options {{
    directory "{folder}";
    listen-on port {PEER[1]} {{ {PEER[0]}; }};
    {extra_listener}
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
                 folder, log, bind_env) as bind, resolver(
                     daemon, folder, PERSISTENT, env, encrypted=encrypted) as warm:
        wait_port(PEER, bind)
        require(Path(f'/proc/{bind.pid}/exe').samefile(tools['named']), 'BIND executable differs')
        control = None
        if encrypted:
            wait_port(upstream, bind)
            control = tls_control(folder, transport, HYBRID, endpoint=endpoint)
        start = time.monotonic()
        pids = [bind.pid, warm.pid]

        def read_one(listener, view, name, kind, ident, *, denial=False):
            before = resolver_queries(log, upstream, sources)
            client_source, _ = VIEWS[view]
            started_ms = round((time.monotonic() - start) * 1000)
            wire = ask(listener, name, kind, ident, source=client_source if first_view else '127.0.0.1')
            stamp = round((time.monotonic() - start) * 1000)
            reply = denial_summary(wire, nsec3=nsec3) if denial else summary(wire)
            after = resolver_queries(log, upstream, sources)
            require(after[:len(before)] == before, 'BIND query log changed between reads')
            delta = after[len(before):]
            if first_view:
                return dict(client=reply, queries=[[name, kind] for _, name, kind in delta],
                            peer_sources=sorted({source for source, _, _ in delta}),
                            started_ms=started_ms, ms=stamp)
            return dict(client=reply, queries=[[name, kind] for _, name, kind in delta], ms=stamp)

        def read(listener, view, ident):
            leaf = read_one(listener, view, LEAF, 1, ident)
            if encrypted:
                leaf['denials'] = {
                    label: read_one(listener, view, name, kind, ident + offset, denial=True)
                    for offset, (label, (name, kind, _)) in enumerate(DENIALS.items(), 1)
                }
            return leaf

        def read_views(listener, ident):
            return {view: read(listener, view, ident) for view in view_order}

        last_warm = None
        for index, (phase, *_unused) in enumerate(PHASES, 1):
            if index != 1:
                publish(index)
                bind.send_signal(signal.SIGHUP)
            deadline = time.monotonic() + 5
            while (serial('.', 59), serial(ZONE, 60)) != (index, index):
                require(bind.poll() is None and time.monotonic() < deadline, 'BIND did not reload both serials')
                time.sleep(0.03)
            observed = authority_read(encrypted=encrypted, nsec3=nsec3)
            fresh = None
            if phase == 'replacement':
                during_backoff = read_views(PERSISTENT, index * 16)
                with resolver(daemon, folder, FRESH, env, encrypted=encrypted) as peer:
                    pids.append(peer.pid)
                    fresh = read_views(FRESH, index * 16 + 12)
            else:
                during_backoff = None
            if last_warm is not None:
                prior = last_warm / 1000 + start
                wait = (FAILURE_TTL if phase == 'replacement' else TTL) + 0.1
                time.sleep(max(0, prior + wait - time.monotonic()))
            cold, cached = {}, {}
            for view in view_order:
                cold[view] = read(PERSISTENT, view, index * 16 + 4)
                cached[view] = read(PERSISTENT, view, index * 16 + 8)
            last_warm = max(map(finish_ms, cached.values()))
            if phase == 'both-ds':
                with resolver(daemon, folder, FRESH, env, encrypted=encrypted) as peer:
                    pids.append(peer.pid)
                    fresh = read_views(FRESH, index * 16 + 12)
            phase_reads = dict(cold=cold, warm=cached, fresh=fresh, during_backoff=during_backoff)
            if not first_view:
                phase_reads = {label: values['strict'] if values is not None else None
                               for label, values in phase_reads.items()}
            phases.append(dict(phase=phase, serial=index, authority=observed, **phase_reads))
    result = dict(namespace=os.readlink('/proc/self/ns/net'), processes=pids, phases=phases)
    if encrypted:
        result.update(transport=transport, tls_control=control)
    if first_view:
        result['view_order'] = list(view_order)
    return result


def check_nsec3(rows, *, ttl):
    for owner, wire, remaining in rows:
        labels = owner.split('.', 1)
        data = bytes.fromhex(wire)
        require(len(labels) == 2 and labels[1] + '.' == ZONE
                and re.fullmatch('[0-9a-v]{32}', labels[0])
                and data.startswith(NSEC3_PARAMS + b'\x14') and len(data) > 26
                and type(remaining) is int and 0 < remaining <= ttl,
                'NSEC3 parameters, owner or TTL differ')


def verify_trial(result, keys, *, nsec3):
    transport = result.get('transport')
    if transport is not None:
        require(transport in TRANSPORTS
                and result['tls_control'] == dict(protocol='TLSv1.3', group=HYBRID,
                                                  alpn='h2' if transport == 'https' else 'dot',
                                                  verification='0 (ok)'),
                'BIND rollover TLS negotiation differs')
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
        denials = authority.get('denials', {})
        require(set(denials) == (DENIALS.keys() if transport else set()),
                f'{phase} BIND denial profiles differ')
        for label, reply in denials.items():
            proof_field, proof_type = ('nsec3', 50) if nsec3 else ('nsecs', 47)
            proofs = reply[proof_field]
            require(reply['aa'] is True and not reply['tc'] and not reply['answer']
                    and reply['rcode'] == DENIALS[label][2] and proofs
                    and all(row[2] == TTL for row in proofs)
                    and {sig['covered'] for sig in reply['signatures']} == {6, proof_type}
                    and sorted(sig['owner'] for sig in reply['signatures'] if sig['covered'] == proof_type)
                        == sorted(proof[0] for proof in proofs)
                    and all((sig['alg'], sig['tag'], sig['size']) == (18, tags['zsk'], 2420)
                            for sig in reply['signatures']),
                    f'{phase}/{label} BIND denial proof differs')
            if nsec3:
                require(not reply['nsecs'], 'NSEC returned in the NSEC3 schedule')
                check_nsec3(proofs, ttl=TTL)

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
            reads = record.get('denials', {})
            require(set(reads) == set(denials), f'{phase}/{label} denial read profiles differ')
            for denial, observed in reads.items():
                expected = denials[denial]
                client = observed['client']
                field = 'nsec3' if nsec3 else 'nsecs'
                client_proofs = client[field]
                expected_proofs = [] if bogus else expected[field]
                require(client['rcode'] == (2 if bogus else expected['rcode'])
                        and client['ad'] is not bogus and not client['tc']
                        and not client['aa'] and not client['cd']
                        and client['ede'] == ([6] if bogus else [])
                        and not client['answer']
                        and client['authority'] == ([] if bogus else expected['authority'])
                        and client['signatures'] == ([] if bogus else expected['signatures'])
                        and [r[:2] for r in client_proofs] == [r[:2] for r in expected_proofs]
                        and all(0 < row[2] <= TTL for row in client_proofs)
                        and (not nsec3 or not client['nsecs']),
                        f'{phase}/{label}/{denial} signed denial differs: {client}')
                owner, kind, _ = DENIALS[denial]
                queries = {tuple(query) for query in observed['queries']}
                question = (owner[:-1], 'A' if kind == 1 else 'AAAA')
                require(question in queries if upstream else not queries,
                        f'{phase}/{label}/{denial} peer work differs: {queries}')
                require(type(observed['ms']) is int and observed['ms'] >= record['ms'],
                        f'{phase}/{label}/{denial} timestamp differs')

        bogus = phase == 'retired-signature'
        read('cold', row['cold'], bogus=bogus, upstream=True)
        read('warm', row['warm'], bogus=bogus)
        require(finish_ms(row['cold']) <= row['warm']['ms'], 'warm read precedes cold read')
        if previous is not None:
            wait = FAILURE_TTL if phase == 'replacement' else TTL
            require(row['cold']['ms'] >= finish_ms(previous['warm']) + wait * 1000,
                    'phase read preceded prior expiry')
        if phase in ('both-ds', 'replacement'):
            read('fresh', row['fresh'], upstream=True)
        else:
            require(row['fresh'] is None, 'unexpected fresh resolver control')
        if phase == 'replacement':
            read('before failure expiry', row['during_backoff'], bogus=True)
            require(finish_ms(previous['warm']) <= row['during_backoff']['ms']
                    and finish_ms(row['during_backoff']) <= row['fresh']['ms']
                    and finish_ms(row['fresh']) < previous['cold']['ms'] + FAILURE_TTL * 1000
                    <= row['cold']['ms'],
                    'failure backoff control order differs')
        else:
            require(row['during_backoff'] is None, 'unexpected failure backoff control')
        previous = row


def verify_mixed_views(result, keys, first_view):
    order = [first_view, 'strict' if first_view == 'ordinary' else 'ordinary']
    require(result['view_order'] == order, 'BIND rollover priming order differs')
    phases = {view: [] for view in order}
    for row in result['phases']:
        authority = {key: row[key] for key in ('phase', 'serial', 'authority')}
        for view in order:
            reads = {}
            for label in ('cold', 'warm', 'fresh', 'during_backoff'):
                batch = row[label]
                if batch is None:
                    reads[label] = None
                    continue
                require(set(batch) == set(order), 'BIND rollover view membership differs')
                read = batch[view]
                source = VIEWS[view][1]
                for observed in (read, *read['denials'].values()):
                    require(observed['peer_sources'] == ([source] if observed['queries'] else []),
                            'BIND rollover peer attribution differs')
                    require(type(observed['started_ms']) is int
                            and 0 <= observed['started_ms'] <= observed['ms'],
                            'BIND rollover read interval differs')
                reads[label] = read
            phases[view].append(dict(authority, **reads))
        first, second = order
        lifetime = FAILURE_TTL if row['phase'] == 'retired-signature' else TTL
        require(finish_ms(row['warm'][first]) <= row['cold'][second]['started_ms']
                and finish_ms(row['cold'][second]) < row['cold'][first]['started_ms'] + lifetime * 1000,
                'BIND rollover cold read did not run while the other view cache was live')
        for label in ('fresh', 'during_backoff'):
            if row[label] is not None:
                require(finish_ms(row[label][first]) <= row[label][second]['started_ms'],
                        f'BIND rollover {label} view timing differs')
    for view in order:
        verify_trial(dict(result, phases=phases[view]), keys, nsec3=True)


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
    profile = record.get('profile')
    require(profile in (None, NSEC_PROFILE, NSEC3_PROFILE, MIXED_PROFILE), 'unexpected BIND rollover profile')
    schedule = ((None, None),) * 2 if profile is None else tuple((mode, None) for mode in TRANSPORTS * 2)
    if profile == MIXED_PROFILE:
        schedule = MIXED_SCHEDULE
    pids = []
    namespaces = set()
    for (mode, first_view), result in zip(schedule, record['runs'], strict=True):
        require(result.get('transport') == mode, 'BIND rollover transport schedule differs')
        require(len(result['processes']) == 4, 'rollover process count differs')
        require(re.fullmatch(r'net:\[\d+\]', result['namespace'])
                and result['namespace'] not in namespaces, 'rollover network namespace reused')
        namespaces.add(result['namespace'])
        pids.extend(result['processes'])
        if first_view:
            verify_mixed_views(result, keys, first_view)
        else:
            verify_trial(result, keys, nsec3=profile == NSEC3_PROFILE)
    require(len(set(pids)) == len(schedule) * 4 and all(type(pid) is int and pid > 0 for pid in pids),
            'reused or invalid rollover process ID')


def verify_record(record):
    verify(record)
    profile = record.get('profile')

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
            if profile == MIXED_PROFILE:
                # Mutate a projected read from the first view. Nested values
                # still address the captured report.
                view = trial['view_order'][0]
                row = dict(row, **{label: row[label][view] if row[label] else None
                                   for label in ('cold', 'warm', 'fresh', 'during_backoff')})
            mutate(row)
        return mutate_phase

    reject('cutover BIND publication differs', change_at('cutover', lambda row: row['authority']['ds'].clear()))
    reject('retired-signature/cold validation result differs',
           change_at('retired-signature', lambda row: row['cold']['client'].update(ad=True)))
    def added_warm_query(row):
        row['warm']['queries'].append([LEAF[:-1], 'A'])
        if profile == MIXED_PROFILE:
            row['warm']['peer_sources'][:] = [VIEWS[MIXED_SCHEDULE[0][1]][1]]

    reject('initial/warm peer work differs', change_at('initial', added_warm_query))
    reject('replacement/before failure expiry validation result differs',
           change_at('replacement', lambda row: row['during_backoff']['client'].update(rcode=0)))
    reject('reused or invalid rollover process ID',
           lambda bad: bad['runs'][1]['processes'].__setitem__(0, bad['runs'][0]['processes'][0]))
    if profile:
        proof_field = 'nsecs' if profile == NSEC_PROFILE else 'nsec3'
        reject('rollover network namespace reused',
               lambda bad: bad['runs'][1].update(namespace=bad['runs'][0]['namespace']))
        reject('BIND rollover TLS negotiation differs',
               lambda bad: bad['runs'][0]['tls_control'].update(group='X25519'))
        reject('initial/warm/nxdomain signed denial differs',
               change_at('initial', lambda row: row['warm']['denials']['nxdomain']['client'][proof_field].clear()))
        reject('retired-signature/cold/nodata signed denial differs',
               change_at('retired-signature', lambda row: row['cold']['denials']['nodata']['client'].update(ad=True)))
    if profile in (NSEC3_PROFILE, MIXED_PROFILE):
        def altered_nsec3(row):
            proof = row['authority']['denials']['nodata']['nsec3'][0]
            proof[1] = '02' + proof[1][2:]

        reject('NSEC3 parameters, owner or TTL differ', change_at('initial', altered_nsec3))
    if profile == MIXED_PROFILE:
        reject('BIND rollover peer attribution differs',
               change_at('initial', lambda row: row['cold']['peer_sources'].__setitem__(0, VIEWS['strict'][1])))
        reject('BIND rollover priming order differs',
               lambda bad: bad['runs'][0]['view_order'].reverse())

        def delayed_cold(bad):
            batch = bad['runs'][0]['phases'][0]['cold']
            batch['strict']['ms'] = batch['ordinary']['started_ms'] + TTL * 1000

        reject('BIND rollover cold read did not run while the other view cache was live', delayed_cold)


@contextmanager
def capture_worker(command, env):
    # Keep successful workers alive on stdin so their network namespaces
    # remain allocated while later trials run. The timeout covers setup and
    # the final hold, and bounds a child that never publishes a result.
    with subprocess.Popen(['timeout', '100', *command], env=env, text=True,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as worker:
        try:
            result = worker.stdout.readline()
            require(result and worker.poll() is None, 'rollover replay worker did not report')
            yield json.loads(result)
        finally:
            worker.stdin.close()
            try:
                status = worker.wait(timeout=5)
            except subprocess.TimeoutExpired:
                worker.kill()
                worker.wait()
                raise
        require(status == 0, 'rollover replay worker exited unsuccessfully')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--bind-build', type=Path)
    mode.add_argument('--verify', type=Path)
    parser.add_argument('--encrypted-named', type=Path, help='BIND named built with DoH support')
    parser.add_argument('--nsec3', action='store_true', help='use NSEC3 for the encrypted rollover zones')
    parser.add_argument('--mixed-views', action='store_true', help='exercise ordinary and strict views on the same daemon')
    parser.add_argument('--trial', type=Path, help=argparse.SUPPRESS)
    parser.add_argument('--daemon', type=Path, help=argparse.SUPPRESS)
    parser.add_argument('--transport', choices=('tcp', *TRANSPORTS), default='tcp', help=argparse.SUPPRESS)
    parser.add_argument('--first-view', choices=VIEWS, help=argparse.SUPPRESS)
    parser.add_argument('--hold-namespace', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.nsec3 and not args.encrypted_named:
        parser.error('--nsec3 requires --encrypted-named')
    if args.mixed_views and not args.nsec3:
        parser.error('--mixed-views requires --nsec3')
    if args.verify:
        verify_record(json.loads(args.verify.read_bytes()))
        return
    tools = {name: args.bind_build.resolve() / name for name in TOOLS}
    if args.encrypted_named:
        tools['named'] = args.encrypted_named.resolve()
    if args.trial:
        anchor = (args.trial / 'root-anchor.public').read_bytes()
        observation = trial(args.trial, tools, args.daemon, anchor, args.transport,
                            nsec3=args.nsec3, first_view=args.first_view)
        print(json.dumps(observation), flush=True)
        if args.hold_namespace:
            sys.stdin.read(1)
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
    with tempfile.TemporaryDirectory(prefix='bind.', dir=storage) as temp, ExitStack() as workers:
        folder = Path(temp)
        anchor, keys = generate_zones(folder, tools, nsec3=args.nsec3)
        (folder / 'root-anchor.public').write_bytes(anchor)
        env = dict(os.environ, TDNS_STALE_PARENT_NETNS=os.readlink('/proc/self/ns/net'))
        modes = TRANSPORTS * 2 if args.encrypted_named else ('tcp', 'tcp')
        schedule = MIXED_SCHEDULE if args.mixed_views else tuple((mode, None) for mode in modes)
        extra_args = ['--encrypted-named', str(tools['named'])] if args.encrypted_named else []
        if args.nsec3:
            extra_args.append('--nsec3')
        for transport, first_view in schedule:
            command = ['unshare', '--user', '--map-root-user', '--net', '--', sys.executable, '-B',
                       str(Path(__file__).resolve()), '--bind-build', str(args.bind_build.resolve()),
                       '--trial', str(folder), '--daemon', str(daemon), '--transport', transport,
                       '--hold-namespace', *extra_args]
            if first_view:
                command.extend(['--first-view', first_view])
            runs.append(workers.enter_context(capture_worker(command, env)))
    require(binaries == {name: sha256(path) for name, path in dict(tools, tdnsd=daemon).items()},
            'rollover executable changed during capture')
    require(runtime == capture_runtime_source(ROOT, commit), 'runtime source changed during capture')
    record = dict(case='S05-PQ-DNSSEC-001', source_commit=commit, runtime_source=runtime,
                  harness=git('rev-parse', f'{commit}:tools/reference'), binary_sha256=binaries,
                  bind_version=subprocess.check_output([tools['named'], '-v'], text=True).strip(),
                  public_keys=keys, runs=runs)
    if args.encrypted_named:
        record['profile'] = NSEC3_PROFILE if args.nsec3 else NSEC_PROFILE
    if args.mixed_views:
        record['profile'] = MIXED_PROFILE
    verify_record(record)
    print(json.dumps(record, indent=2))


if __name__ == '__main__':
    main()
