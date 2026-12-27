"""Measure ML-DSA-44 online signing and presigned zone service through PowerDNS Authoritative."""
import argparse
import base64
from collections import Counter
from contextlib import closing
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile

from check_bind_ipv6_forwarding import service
from check_bind_parent_ds import FIXTURES, ROOT, SCENARIOS, sha256, tcp_exchange, wait_port
from check_mtl_dot import build_fixture_daemon
from check_mtl_forks import clean_source, wire_name
from check_mtl_rollover import key_id
from compare_policy_lists import require
from policy_report_wire import read_name, record_sections
from replay_native_stale_referral import require_isolated_namespace
from runtime_source import capture_runtime_source, validate_runtime_source

PIN = '3c046737bd0f18543d325cc30071b9f393c033db'
VERSION = '5.2.0-alpha2.199.master.g3c046737b'
PEER = ('127.0.0.12', 18553)
RESOLVER = ('127.0.0.1', 15354)
ZONE = 'example.test.'
LEAF = 'www.' + ZONE
ABSENT = 'absent.' + ZONE
CASES = ('online', 'online-bad-ds', *SCENARIOS)


def package_files(prefix):
    return dict(server=prefix / 'usr/sbin/pdns_server', util=prefix / 'usr/bin/pdnsutil',
                control=prefix / 'usr/bin/pdns_control', backend=prefix / 'usr/lib/x86_64-linux-gnu/pdns/libbindbackend.so',
                schema=prefix / 'usr/share/pdns-backend-bind/schema/bind-dnssec.schema.sqlite3.sql')


def setup_database(root, files):
    database = root / 'zones.sqlite3'
    with closing(sqlite3.connect(database)) as db, db:
        db.executescript(files['schema'].read_text())
    (root / 'pdns.conf').write_text(f'''launch=bind
module-dir={files['backend'].parent}
bind-config={root}/named.conf
bind-dnssec-db={database}
local-address={PEER[0]}
local-port={PEER[1]}
socket-dir=.
disable-syslog=yes
security-poll-suffix=
log-dns-queries=yes
loglevel=6
''')


def setup_zones(root, files, scenario):
    def util(*args):
        process = subprocess.run([files['util'], f'--config-dir={root}', *args], cwd=root,
                                 text=True, capture_output=True, timeout=8)
        require(process.returncode == 0, f'pdnsutil {args[0:2]} failed: {process.stderr}')
        return process.stdout

    manifest = json.loads((FIXTURES / 'manifest.json').read_bytes())
    origins = ('.', 'test.', ZONE)
    paths = {origin: root / f'zone{i}' for i, origin in enumerate(origins)}
    if scenario in SCENARIOS:
        paths = {origin: FIXTURES / manifest['zones'][variant] for origin, variant
                 in zip(origins, manifest['scenarios'][scenario], strict=True)}
    (root / 'named.conf').write_text(''.join(f'zone "{origin}" {{ type master; file "{path}"; }};\n'
                                             for origin, path in paths.items()))
    if scenario in SCENARIOS:
        for origin in origins:
            util('zone', 'set-presigned', origin)
        return manifest['root_anchor_base64']

    # Sign bottom-up so each parent publishes the child's actual SHA-256 DS.
    delegation = ''
    for origin, algorithm in [(ZONE, 'mldsa44'), ('test.', 'ed25519'), ('.', 'ed25519')]:
        ns = 'ns.' + origin if origin != '.' else 'ns.'
        content = (f'{origin} 60 IN SOA {ns} hostmaster. 1 60 60 3600 60\n'
                   f'{origin} 60 IN NS {ns}\n{ns} 60 IN A {PEER[0]}\n' + delegation)
        if origin == ZONE:
            content += f'{LEAF} 60 IN A 192.0.2.18\n'
        paths[origin].write_text(content)
        util('zone', 'add-key', origin, 'ksk', 'active', 'published', algorithm)
        if origin != '.':
            exported = util('zone', 'export-ds', origin)
            fields = [line.partition(';')[0].split() for line in exported.splitlines()]
            ds, = [f[-4:] for f in fields if len(f) >= 5 and f[-5].upper() == 'DS' and f[-2] == '2']
            if scenario == 'online-bad-ds' and origin == ZONE:
                ds[-1] = ('0' if ds[-1][0] != '0' else '1') + ds[-1][1:]
            delegation = f'{origin} 60 IN NS {ns}\n{ns} 60 IN A {PEER[0]}\n{origin} 60 IN DS {" ".join(ds)}\n'
    return root_key(root, util)


def root_key(root, util):
    # IDs come from SQLite. Export only the root public DNSKEY via pdnsutil.
    with closing(sqlite3.connect(root / 'zones.sqlite3')) as db:
        row, = db.execute("SELECT id FROM cryptokeys WHERE domain IN ('','.')")
    public = util('zone', 'export-dnskey', '.', str(row[0])).partition(';')[0].split()
    require(public[-4:-1] == ['257', '3', '15'], 'missing public fixture root')
    return public[-1]


def ask(endpoint, name, kind, ident, *, udp=False, source='127.0.0.1', cd=False):
    packet = (struct.pack('!6H', ident, 0x0100 | (16 if cd else 0), 1, 0, 0, 1)
              + wire_name(name) + struct.pack('!HH', kind, 1) + struct.pack('!BHHIH', 0, 41, 1232, 0x8000, 0))
    if udp:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind((source, 0))
            sock.connect(endpoint)
            sock.settimeout(4)
            sock.send(packet)
            wire = sock.recv(65535)
    else:
        wire = tcp_exchange(endpoint, packet, source=(source, 0))
    qname, end = read_name(wire, 12)
    rid, flags, qd = struct.unpack_from('!HHH', wire)
    require(qd == 1 and rid == ident and flags & 0x8000 and qname + '.' == name
            and wire[end:end + 4] == struct.pack('!HH', kind, 1), 'DNS response correlation differs')
    return wire


def summary(wire):
    flags, = struct.unpack_from('!H', wire, 2)
    answers, auth, extra = record_sections(wire)
    sigs = []
    for r in answers + auth:
        if r.kind == 46:
            signer, offset = read_name(wire, r.offset + 18)
            sig = wire[offset:r.offset + len(r.data)]
            sigs.append(dict(owner=r.owner, covered=int.from_bytes(r.data[:2]), alg=r.data[2],
                             tag=int.from_bytes(r.data[16:18]), signer=signer, size=len(sig), sha256=hashlib.sha256(sig).hexdigest()))
    ede = []
    for opt in (r for r in extra if r.kind == 41):
        cursor = 0
        while cursor < len(opt.data):
            code, size = struct.unpack_from('!HH', opt.data, cursor)
            cursor += 4
            require(cursor + size <= len(opt.data), 'truncated EDNS option')
            if code == 15:
                require(size >= 2, 'invalid EDE')
                ede.append(int.from_bytes(opt.data[cursor:cursor + 2]))
            cursor += size
    nsecs = [(r.owner, read_name(wire, r.offset)[0], r.ttl) for r in auth if r.kind == 47]
    return dict(nsecs=nsecs, rcode=flags & 15, ad=bool(flags & 32), aa=bool(flags & 1024), tc=bool(flags & 512),
                cd=bool(flags & 16), size=len(wire), ede=ede,
                answer=sorted(r.kind for r in answers), authority=sorted(r.kind for r in auth),
                addresses=[str(ipaddress.IPv4Address(r.data)) for r in answers if r.kind == 1],
                signatures=sorted(sigs, key=lambda s: (s['covered'], s['alg'], s['tag'])))


def signed_leaf(packets):
    """Retain public DNSKEY/DS fields and DNSSEC signatures for replay without PowerDNS."""
    keys = [base64.b64encode(r.data).decode() for r in record_sections(packets['keys'])[0] if r.kind == 48]
    ds = [r.data.hex() for r in record_sections(packets['ds'])[0] if r.kind == 43]
    signatures = []
    for r in record_sections(packets['leaf'])[0]:
        if r.kind == 46:
            signer, offset = read_name(packets['leaf'], r.offset + 18)
            require(signer + '.' == ZONE, 'unexpected leaf signer')
            signature = packets['leaf'][offset:r.offset + len(r.data)]
            signatures.append(dict(header=r.data[:18].hex(), signature=base64.b64encode(signature).decode()))
    return dict(keys=sorted(keys), ds=sorted(ds), signatures=sorted(signatures, key=lambda s: s['header']))


def public_keys(vector):
    keys = {}
    for value in vector['keys']:
        wire = base64.b64decode(value, validate=True)
        flags, protocol, alg = struct.unpack_from('!HBB', wire)
        tag, _ = key_id(wire)
        require(flags in (256, 257) and protocol == 3 and alg in (15, 18)
                and len(wire) == (1316 if alg == 18 else 36) and (alg, tag) not in keys, 'invalid child DNSKEY')
        keys[alg, tag] = wire
    return keys


def verify_signatures(result, root):
    """Use OpenSSL's Ed25519 and ML-DSA implementations on canonical A RRset data."""
    keys = public_keys(result['public'])
    for item in result['public']['signatures']:
        header = bytes.fromhex(item['header'])
        covered, alg, labels, ttl, _, _, tag = struct.unpack('!HBBIIIH', header)
        require((covered, labels, ttl) == (1, 3, 60), 'unexpected signed A header')
        key = keys[alg, tag][4:]
        # RFC 8410 and RFC 9881 SubjectPublicKeyInfo with absent parameters.
        prefix = bytes.fromhex('30820532300b06096086480165030403110382052100' if alg == 18 else '302a300506032b6570032100')
        (root / 'public.der').write_bytes(prefix + key)
        addr, = result['direct']['leaf']['addresses']
        signed = (header + wire_name(ZONE) + wire_name(LEAF) + struct.pack('!HHIH', 1, 1, ttl, 4)
                  + ipaddress.IPv4Address(addr).packed)
        (root / 'signed.bin').write_bytes(signed)
        (root / 'rrsig.bin').write_bytes(base64.b64decode(item['signature'], validate=True))
        validation = subprocess.run(['openssl', 'pkeyutl', '-verify', '-rawin', '-pubin', '-keyform', 'DER',
            '-inkey', 'public.der', '-in', 'signed.bin', '-sigfile', 'rrsig.bin'], cwd=root, capture_output=True)
        invalid = alg == 18 and result['scenario'] in ('bad_leaf', 'mixed_bad_pq', 'pqonly_bad_pq')
        require((validation.returncode == 1 and b'Signature Verification Failure' in validation.stdout) if invalid
                else validation.returncode == 0, 'OpenSSL leaf verification differs: ' + validation.stderr.decode())


def peer_queries(path):
    events = []
    for line in path.read_text().splitlines():
        if ' wants ' not in line:
            continue
        found = re.search(r"(TCP )?Remote (\S+) wants '([^'|]+)\|([A-Z0-9]+)', do = 1, bufsize = 1232:", line)
        require(found is not None, 'unrecognized PowerDNS query or missing DO')
        tcp, source, owner, kind = found.groups()
        events.append(['tcp' if tcp else 'udp', source, owner, kind])
    return events


def authority_service(files, root, log):
    # The server and pdns_control share a short socket name in a private directory.
    return service([files['server'], f'--config-dir={root}'], root, log, os.environ)


def counters(control, root):
    raw = subprocess.check_output([control, f'--config-dir={root}', 'show', '*'],
                                  cwd=root, text=True, timeout=4)
    return {k: int(v) for k, v in re.findall(r'(?:^|,)(udp-queries|tcp-queries)=(\d+)', raw)}


def trial(prefix, daemon, scenario):
    require_isolated_namespace()
    files = package_files(prefix)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        setup_database(root, files)
        key = base64.b64decode(setup_zones(root, files, scenario), validate=True)
        require(len(key) == 32, 'fixture root must be Ed25519')
        route = dict(mode='udp', address=f'{PEER[0]}:{PEER[1]}', source='127.0.0.22', validate=True, fixture_key=list(key))
        views = [dict(clients=f'127.0.0.{n}/32', default=route, require_pq_dnssec=n == 32) for n in (31, 32)]
        (root / 'resolver.json').write_text(json.dumps(dict(views=views)))
        args = [daemon, '--resolver-config', 'resolver.json', '--admin-listen', '127.0.0.1:0', '--dns-listen', '127.0.0.1:15354']
        with authority_service(files, root, root / 'peer.log') as peer:
            wait_port(PEER, peer)
            with service(args, root, root / 'daemon.log', os.environ) as resolver:
                wait_port(RESOLVER, resolver)
                start = counters(files['control'], root)
                direct = {}
                packets = {}
                for i, (label, owner, kind) in enumerate([('udp', LEAF, 1), ('leaf', LEAF, 1), ('keys', ZONE, 48),
                                                           ('ds', ZONE, 43), ('denial', ABSENT, 1)]):
                    packets[label] = ask(PEER, owner, kind, 44 + i, udp=label == 'udp')
                    direct[label] = summary(packets[label])
                counts = [counters(files['control'], root)]
                clients = []
                for n in (31, 32):
                    for name, cd, udp in [(LEAF, False, True), (LEAF, False, False), (LEAF, False, False),
                                          (ABSENT, False, False), (LEAF, True, False)]:
                        clients.append(summary(ask(RESOLVER, name, 1, 100 + len(clients), cd=cd, udp=udp, source=f'127.0.0.{n}')))
                        counts.append(counters(files['control'], root))
                require(Path(f'/proc/{peer.pid}/exe').samefile(files['server'])
                        and Path(f'/proc/{resolver.pid}/exe').samefile(daemon), 'unexpected running executables')
                result = dict(scenario=scenario, direct=direct, public=signed_leaf(packets), initial_counts=start,
                            counts=counts, queries=peer_queries(root / 'peer.log'), clients=clients, pids=[peer.pid, resolver.pid],
                            namespace=os.readlink('/proc/self/ns/net'), outer=os.environ['TDNS_STALE_PARENT_NETNS'])
                verify_signatures(result, root)
                return result


def check_direct(result):
    scenario = result['scenario']
    direct = result['direct']
    mixed = scenario.startswith(('mixed', 'pqonly'))
    algs = [15, 18] if mixed else [18]
    addr = '192.0.2.18' if scenario.startswith('online') else '192.0.2.81'
    ds_algs = [15, 18] if scenario.startswith('mixed') else [18]
    keys = public_keys(result['public'])
    expected_keys = len(algs) if scenario.startswith('online') else 2 * len(algs)
    require(len(keys) == expected_keys, 'published key count differs')
    stored_ds = [bytes.fromhex(value) for value in result['public']['ds']]
    require(sorted(ds[2] for ds in stored_ds) == ds_algs, 'advertised DS algorithms differ')
    for ds in stored_ds:
        tag, alg, digest = struct.unpack_from('!HBB', ds)
        key = keys[alg, tag]
        require(key[:2] == b'\x01\x01' and len(ds) == 36 and digest == 2, 'invalid child DS or KSK')
        hashed = hashlib.sha256(wire_name(ZONE) + key).digest()
        differences = [i for i, (a, b) in enumerate(zip(ds[4:].hex(), hashed.hex(), strict=True)) if a != b]
        require(differences == {'online-bad-ds': [0], 'bad_ds': [63]}.get(scenario, []), 'parent DS digest differs')

    require(set(direct) == {'udp', 'leaf', 'keys', 'ds', 'denial'}, 'authority controls differ')
    for label, row in direct.items():
        require(row['aa'] is True and row['ad'] is row['cd'] is False and row['ede'] == []
                and row['tc'] is (label == 'udp') and type(row['rcode']) is int and row['rcode'] == (3 if label == 'denial' else 0)
                and row['addresses'] == ([addr] if label == 'leaf' else []), 'authoritative response differs')
    expected = {'udp': ([], []), 'leaf': ([1] + [46] * len(algs), []),
                'keys': (sorted([46, 48] * expected_keys), []), 'ds': ([43] * len(ds_algs) + [46], []),
                'denial': ([], [6] + [46] * (2 * len(algs)) + [47])}
    for label, (answer, auth) in expected.items():
        row = direct[label]
        require((row['answer'], row['authority']) == (answer, auth) and 12 <= row['size'] <= 65535
                and (label != 'udp' or row['size'] <= 1232), f'{label}: unexpected authority sections')
        require(row['nsecs'] == ([[ZONE[:-1], 'ns.' + ZONE[:-1], 60]] if label == 'denial' else []),
                'NSEC owner or successor differs')
    for label, covered_algs in [('leaf', [(1, a) for a in algs]), ('ds', [(43, 15)]),
                                ('keys', sorted((48, a) for a, _ in keys)),
                                ('denial', [(k, a) for k in (6, 47) for a in algs])]:
        sigs = direct[label]['signatures']
        require([(s['covered'], s['alg']) for s in sigs] == covered_algs, f'{label}: RRSIG set differs')
        for s in sigs:
            require(s['size'] == (2420 if s['alg'] == 18 else 64)
                    and s['owner'] == (LEAF if label == 'leaf' else ZONE)[:-1]
                    and s['signer'] == ('test' if label == 'ds' else ZONE[:-1])
                    and (label == 'ds' or (s['alg'], s['tag']) in keys)
                    and re.fullmatch(r'[0-9a-f]{64}', s['sha256']), 'RRSIG identity differs')
    sig_ids = []
    for item in result['public']['signatures']:
        header = bytes.fromhex(item['header'])
        covered, alg, labels, ttl, expires, inception, tag = struct.unpack('!HBBIIIH', header)
        sig = base64.b64decode(item['signature'], validate=True)
        require((covered, labels, ttl) == (1, 3, 60) and expires > inception and (alg, tag) in keys,
                'invalid public leaf signature header')
        sig_ids.append((alg, tag, len(sig), hashlib.sha256(sig).hexdigest()))
    require(sorted(sig_ids) == [(s['alg'], s['tag'], s['size'], s['sha256']) for s in direct['leaf']['signatures']],
            'public signature differs from served A')


def check_clients(result):
    scenario = result['scenario']
    rows = result['clients']
    require(len(rows) == 10, 'missing client observations')
    for i, row in enumerate(rows):
        stage = i % 5
        udp, denial, cd = stage == 0, stage == 3, stage == 4
        bogus = scenario in ('online-bad-ds', 'bad_ds') or (not denial and (scenario == 'bad_leaf'
                or (i >= 5 and scenario in ('mixed_bad_pq', 'pqonly_bad_pq'))))
        error = bogus and not cd
        require(type(row['rcode']) is int and row['rcode'] == (2 if error else 3 if denial else 0) and row['ad'] is (not bogus)
                and row['aa'] is False and row['cd'] is cd and row['tc'] is (udp and not bogus)
                and row['ede'] == ([6] if bogus else []), 'client DNSSEC disposition differs')
        direct = result['direct']['udp' if udp else 'denial' if denial else 'leaf']
        for field in ('answer', 'authority', 'nsecs', 'addresses', 'signatures'):
            require(row[field] == ([] if error else direct[field]), f'client {field} differs from authority or SERVFAIL')
        require(12 <= row['size'] <= (1232 if udp else 65535), 'client wire size differs')


def check_observer(result):
    queries = result['queries']
    start = result['initial_counts']
    require(set(start) == {'udp-queries', 'tcp-queries'}
            and all(type(value) is int and value == 0 for value in start.values())
            and len(result['counts']) == 11,
            'missing observer baseline or sample')
    pos = 0
    for i, end in enumerate(result['counts']):
        require(set(end) == set(start) and all(type(v) is int and v >= start[k] for k, v in end.items()),
                'authority counters decreased or missing')
        udp, tcp = (end[k] - start[k] for k in ('udp-queries', 'tcp-queries'))
        phase = queries[pos:pos + udp + tcp]
        pos += udp + tcp
        start = end
        require(Counter(q[0] for q in phase) == Counter(udp=udp, tcp=tcp), 'authority log and counters disagree')
        if i == 0:
            control = [('udp', LEAF, 'A'), ('tcp', LEAF, 'A'), ('tcp', ZONE, 'DNSKEY'),
                       ('tcp', ZONE, 'DS'), ('tcp', ABSENT, 'A')]
            require(phase == [[t, '127.0.0.1', n[:-1], k] for t, n, k in control], 'direct peer observer failed')
            continue
        require(all(q[1] == '127.0.0.22' for q in phase), 'wrong resolver source address')
        stage = (i - 1) % 5
        if stage in (1, 2):
            require(not phase, 'warm leaf reached the authority')
        elif stage in (0, 3):
            leaf = (ABSENT if stage == 3 else LEAF)[:-1]
            require([q[0] for q in phase if q[2:] == [leaf, 'A']] == ['udp', 'tcp'],
                    'missing UDP to TCP fallback at the authority')
            if stage == 0:
                require({(ZONE[:-1], 'DNSKEY'), (ZONE[:-1], 'DS'), ('test', 'DNSKEY'), ('test', 'DS'),
                         ('.', 'DNSKEY')} <= {(q[2], q[3]) for q in phase}, 'incomplete root-to-leaf validation work')
    require(pos == len(queries), 'unattributed authority queries')


FILES = {
    'server': '4dbb577435554a8032031d9684b07af257cfdb417844c63b2832fae1af95306c',
    'util': 'b5812fb14dfc0125db844580686067ec4f7c14ac957b3d7b741527fb8aed4488',
    'control': 'a73e80c4650ef6ba02e9c070262291749f8cf662375e94ac3e701f749272f22a',
    'backend': '2bf5d16520c52a2ce017ef7279ae8a4e9a44c03e7fe4d92147b4dcd7f887e7f0',
    'schema': 'b8c9abc2b08d951908eadd456c88349ff15e929a604bc03e76e62da5c1b9e41e',
}


def fixtures():
    manifest = FIXTURES / 'manifest.json'
    return {p.name: sha256(p) for p in (manifest, *(FIXTURES / v for v in json.loads(manifest.read_bytes())['zones'].values()))}


def verify(record, *, require_current=True):
    commit = record['source_commit']
    require(re.fullmatch(r'[0-9a-f]{40}', commit), 'invalid capture revision')
    subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'], cwd=ROOT, check=True)
    validate_runtime_source(record['runtime_source'], ROOT, commit, require_current=require_current)
    tree = subprocess.check_output(['git', 'rev-parse', f'{commit}:tools/reference'], cwd=ROOT, text=True).strip()
    require(record['openssl'].startswith('OpenSSL 3.') and record['case'] == 'S05-PQ-DNSSEC-001' and record['source_tree'] == tree
            and record['pdns_commit'] == PIN and record['version'] == VERSION and record['algorithm'] == '18 - MLDSA44 using OpenSSL MLDSA'
            and record['package_files'] == FILES and record['fixtures'] == fixtures()
            and re.fullmatch(r'[0-9a-f]{64}', record['daemon_sha256']), 'capture provenance differs')
    pids, generated = set(), set()
    for scenario, pair in zip(CASES, record['pairs'], strict=True):
        require(len(pair) == 2, 'missing repetition')
        for row in pair:
            require(row['scenario'] == scenario and all(re.fullmatch(r'net:\[[0-9]+\]', row[k]) for k in ('namespace', 'outer'))
                    and row['namespace'] != row['outer'], 'trial identity differs')
            ids = row['pids']
            require(len(set(ids)) == len(ids) == 2 and all(type(p) is int and p > 0 for p in ids)
                    and pids.isdisjoint(ids), 'reused trial process')
            pids.update(ids)
            check_direct(row)
            check_clients(row)
            check_observer(row)
            if scenario.startswith('online'):
                key, = row['public']['keys']
                require(key not in generated, 'online signer reused a trial key')
                generated.add(key)
        require(pair[0]['queries'] == pair[1]['queries'], 'peer work changed across repeats')
        if scenario in SCENARIOS:
            require(all(pair[0][k] == pair[1][k] for k in ('public', 'direct', 'clients')), 'presigned repeat differs')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prefix', type=Path, help='extracted PowerDNS server and BIND backend packages')
    parser.add_argument('--verify-signatures', type=Path, help='verify public A signatures offline with OpenSSL 3.5+')
    parser.add_argument('--child', choices=CASES, help=argparse.SUPPRESS)
    parser.add_argument('--daemon', type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.verify_signatures:
        report = json.loads(args.verify_signatures.read_bytes())
        verify(report, require_current=False)
        with tempfile.TemporaryDirectory() as tmp:
            for pair in report['pairs']:
                for row in pair:
                    verify_signatures(row, Path(tmp))
        print('PowerDNS A signature verification matched all 18 trials, including altered PQ signatures.')
        return
    if not args.prefix:
        parser.error('capture requires --prefix')
    prefix = args.prefix.resolve()
    if args.child:
        print(json.dumps(trial(prefix, args.daemon.resolve(), args.child)))
        return
    sources = ['tools/reference', str(FIXTURES.relative_to(ROOT))]
    commit = clean_source(sources)
    runtime = capture_runtime_source(ROOT, commit)
    files = package_files(prefix)
    require({k: sha256(v) for k, v in files.items()} == FILES, 'PowerDNS package file differs')
    with tempfile.TemporaryDirectory() as tmp:
        # Capability discovery must not read the host's service configuration.
        (Path(tmp) / 'pdns.conf').write_text(f"module-dir={files['backend'].parent}\n")
        version = subprocess.run([files['server'], f'--config-dir={tmp}', '--version'],
                                 text=True, capture_output=True, check=True)
        require(f'PowerDNS Authoritative Server {VERSION} ' in version.stdout and 'libcrypto-mldsa44' in version.stdout,
                'PowerDNS ML-DSA feature or version differs')
        algorithms = subprocess.check_output([files['util'], f'--config-dir={tmp}', 'list-algorithms', 'with-backend'], text=True)
    algorithm, = [l.strip() for l in algorithms.splitlines() if l.strip().startswith('18 -')]
    daemon = build_fixture_daemon()
    daemon_digest = sha256(daemon)
    pairs = []
    for scenario in CASES:
        pair = []
        for _ in range(2):
            command = ['unshare', '--user', '--map-root-user', '--net', '--', sys.executable, '-B', __file__,
                       '--prefix', prefix, '--daemon', daemon, '--child', scenario]
            row = json.loads(subprocess.check_output(command, timeout=30, env=dict(os.environ,
                TDNS_STALE_PARENT_NETNS=os.readlink('/proc/self/ns/net'))))
            check_direct(row)
            check_clients(row)
            check_observer(row)
            pair.append(row)
        pairs.append(pair)
    require(clean_source(sources) == commit and sha256(daemon) == daemon_digest
            and {k: sha256(v) for k, v in files.items()} == FILES, 'sources or executables changed')
    record = dict(case='S05-PQ-DNSSEC-001', source_commit=commit, runtime_source=runtime, pdns_commit=PIN,
                  package_files=FILES, openssl=subprocess.check_output(['openssl', 'version'], text=True).strip(), version=VERSION, algorithm=algorithm, fixtures=fixtures(),
                  daemon_sha256=daemon_digest, pairs=pairs, source_tree=subprocess.check_output(
                      ['git', 'rev-parse', f'{commit}:tools/reference'], cwd=ROOT, text=True).strip())
    verify(record)
    print(json.dumps(record, indent=2))


if __name__ == '__main__':
    main()
