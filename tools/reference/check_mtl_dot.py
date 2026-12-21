"""Measure algorithm-19 parent DS validation over an independent native DoT authority."""
import argparse
import base64
import contextlib
import hashlib
import itertools
import ipaddress
import json
import os
import re
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time

from check_bind_ipv6_forwarding import CLIENT_ECS, HOST, HYBRID, SOURCE, service, tls_control
from check_bind_parent_ds import ROOT, sha256, wait_port
from check_mtl_forks import ABSENT, FIXTURE, LEAF, PINS, ZONE, clean_source, exchange, wire_name, zone_anchor
from check_mtl_rollover import signature_observations, zone_signatures
from compare_policy_lists import require
from compare_resolver_ecs_wire import ecs_option
from policy_report_wire import read_name, record_sections
from replay_daemon_dnssec import certificates
from replay_native_ecs_private import parse_ecs_option
from replay_native_stale_referral import require_isolated_namespace
from runtime_source import capture_runtime_source, validate_runtime_source

PARENTS = ROOT / 'evidence/s05/fixtures/q044-mtl-dot'
PEER = ('::1', 8854)
RESOLVER = ('::1', 15354)
CASES = ('valid', 'altered', 'bad_ds')
PHASES = ('leaf', 'warm_leaf', 'denial', 'warm_denial')
MARK = 0x6600


def configure(root, scenario, observed, *, parent_path=None):
    zone = FIXTURE.read_text()
    if scenario == 'altered':
        require(zone.count('192.0.2.19') == 1, 'positive fixture changed')
        zone = zone.replace('192.0.2.19', '192.0.2.99')
    (root / 'mtl.zone').write_text(zone)
    parent = 'example-bad-ds.zone' if scenario == 'bad_ds' else 'example.zone'
    tap = f'''dnstap:
    dnstap-enable: yes
    dnstap-socket-path: "{root}/tap.sock"
    dnstap-log-auth-query-messages: yes
''' if observed else ''
    (root / 'nsd.conf').write_text(f'''server:
    ip-address: ::1@8854
    tls-port: 8854
    tls-service-key: "{root}/leaf.key"
    tls-service-pem: "{root}/cert.pem"
    zonesdir: "{root}"
    username: ""
    chroot: ""
    pidfile: "{root}/nsd.pid"
    xfrdfile: "{root}/xfrd"
    xfrdir: "{root}"
    zonelistfile: "{root}/zonelist"
    server-count: 1
remote-control:
    control-enable: no
{tap}''' + ''.join(f'zone:\n    name: "{origin}"\n    zonefile: "{path}"\n'
                  for origin, path in [('.', PARENTS / 'root.zone'), ('example.', parent_path or PARENTS / parent),
                                       (ZONE, root / 'mtl.zone')]))
    keys = [line.split()[7] for line in (PARENTS / 'root.zone').read_text().splitlines()
            if line.split()[:7] == ['.', '60', 'IN', 'DNSKEY', '257', '3', '15']]
    key, = keys
    route = dict(mode='tls', address='[::1]:8854', source=SOURCE, tls_name=HOST,
                 validate=True, ecs=True, fixture_key=list(base64.b64decode(key, validate=True)))
    (root / 'resolver.json').write_text(json.dumps(dict(views=[dict(
        clients='::1/128', default=route, require_pq_dnssec=True)])))


def authority_question(context, owner, kind, ident, *, dnssec=False):
    packet = struct.pack('!6H', ident, 0, 1, 0, 0, int(dnssec)) + wire_name(owner) + struct.pack('!HH', kind, 1)
    if dnssec:
        packet += struct.pack('!BHHIH', 0, 41, 1232, 0x8000, 0)
    with socket.create_connection(PEER, timeout=3) as raw, context.wrap_socket(raw, server_hostname=HOST) as tls:
        require(tls.selected_alpn_protocol() == 'dot', 'missing DoT ALPN on marker')
        tls.sendall(struct.pack('!H', len(packet)) + packet)
        with tls.makefile('rb') as stream:
            size, = struct.unpack('!H', stream.read(2))
            wire = stream.read(size)
        require(len(wire) == size and struct.unpack_from('!H', wire)[0] == ident, 'incomplete authority answer')
        return wire


def marker(context, index):
    # A direct SOA query brackets each interval in the authority's own event stream.
    wire = authority_question(context, ZONE, 6, MARK + index)
    require(any(rr.kind == 6 and rr.owner + '.' == ZONE for rr in record_sections(wire)[0]),
            'authority marker did not complete')


def read_tap(path, descriptor):
    # Protobuf is only needed during capture. The offline record contains typed DNS observations.
    from google.protobuf import descriptor_pb2, descriptor_pool, message_factory
    definitions = descriptor_pb2.FileDescriptorSet.FromString(descriptor.read_bytes())
    pool = descriptor_pool.DescriptorPool()
    for entry in definitions.file:
        pool.Add(entry)
    desc = pool.FindMessageTypeByName('dnstap.Dnstap')
    if hasattr(message_factory, 'GetMessageClass'):
        cls = message_factory.GetMessageClass(desc)
    else:
        cls = message_factory.MessageFactory(pool).GetPrototype(desc)
    groups, marker_count = [], 0
    data = path.read_bytes()
    pos = 0
    controls = []
    while pos < len(data):
        size, = struct.unpack_from('!I', data, pos)
        pos += 4
        if not size:  # Frame Streams control frame
            size, = struct.unpack_from('!I', data, pos)
            frame = data[pos + 4:pos + 4 + size]
            require(len(frame) == size and size >= 4, 'incomplete Frame Streams control')
            kind, = struct.unpack_from('!I', frame)
            content = b'protobuf:dnstap.Dnstap'
            require((not controls and pos == 4 and frame == struct.pack('!III', 2, 1, len(content)) + content)
                    or (controls == [2] and kind == 3 and size == 4 and pos + 4 + size == len(data)),
                    'unexpected dnstap control frame')
            controls.append(kind)
            pos += 4 + size
            continue
        require(controls == [2] and size <= len(data) - pos, 'incomplete or unframed dnstap message')
        envelope = cls.FromString(data[pos:pos + size])
        pos += size
        m = envelope.message
        require(envelope.IsInitialized() and envelope.type == 1 and m.type == 1 and m.socket_family == 2
                and m.socket_protocol == 2 and str(ipaddress.ip_address(m.response_address)) == '::1'
                and m.response_port == PEER[1], 'unexpected authority observation')
        wire = m.query_message
        ident, flags, questions = struct.unpack_from('!3H', wire)
        owner, end = read_name(wire, 12)
        kind, dns_class = struct.unpack_from('!HH', wire, end)
        source = str(ipaddress.ip_address(m.query_address))
        require(questions == 1 and dns_class == 1 and flags & 0x8000 == 0, 'unexpected DNS question')
        if source == '::1':
            require(ident == MARK + marker_count and owner + '.' == ZONE and kind == 6, 'marker order differs')
            marker_count += 1
            groups.append([])
        else:
            require(source == SOURCE and groups, 'resolver source or initial marker differs')
            _, _, extra = record_sections(wire)
            edns, = [rr for rr in extra if rr.kind == 41]
            groups[-1].append(dict(owner=owner or '.', kind=kind, source=source, port=m.query_port,
                                   do=bool(edns.ttl & 0x8000), ecs=parse_ecs_option(edns.data)))
    require(controls == [2, 3] and pos == len(data) and marker_count == len(PHASES) + 1 and not groups[-1],
            'incomplete dnstap stream or unbracketed resolver work')
    return groups[:-1]


def prepare_tls(root):
    env = certificates(root)
    subprocess.run(['openssl', 'x509', '-inform', 'DER', '-in', 'cert.der', '-out', 'cert.pem'], cwd=root, check=True)
    (root / 'openssl.cnf').write_text('openssl_conf = init\n[init]\nssl_conf = config\n[config]\nsystem_default = tls\n'
                                     f'[tls]\nGroups = {HYBRID}\n')
    return env


def trial(nsd, daemon, family, scenario, collector=None, protoc=None):
    require_isolated_namespace()
    subprocess.run(['ip', '-6', 'addr', 'add', SOURCE + '/128', 'dev', 'lo', 'nodad'], check=True)
    with tempfile.TemporaryDirectory() as folder, contextlib.ExitStack() as stack:
        root = Path(folder)
        env = prepare_tls(root)
        configure(root, scenario, collector is not None)
        if collector:
            proto = nsd.parent / 'dnstap/dnstap.proto'
            subprocess.run([protoc, '-I', proto.parent, '--descriptor_set_out', root / 'schema', proto], check=True)
            tap = stack.enter_context(service([collector, '-t', 'protobuf:dnstap.Dnstap', '-u', root / 'tap.sock',
                                              '-w', root / 'frames'], root, root / 'collector.log', env))
            deadline = time.monotonic() + 4
            while not (root / 'tap.sock').is_socket():
                require(tap.poll() is None and time.monotonic() < deadline, 'dnstap collector startup failed')
                time.sleep(0.01)
        with service([nsd, '-d', '-c', 'nsd.conf'], root, root / 'nsd.log',
                     dict(env, OPENSSL_CONF=str(root / 'openssl.cnf'))) as authority:
            wait_port(PEER, authority)
            control = tls_control(root, 'tls', HYBRID)
            context = ssl.create_default_context(cafile=root / 'ca.crt')
            context.set_alpn_protocols(['dot'])
            args = [daemon, '--admin-listen', '[::1]:0', '--dns-listen', '[::1]:15354',
                    '--resolver-config', 'resolver.json', '--tls-require-hybrid']
            replies = []
            with service(args, root, root / 'daemon.log', env) as resolver:
                wait_port(RESOLVER, resolver)
                require(Path(f'/proc/{authority.pid}/exe').samefile(nsd) and
                        Path(f'/proc/{resolver.pid}/exe').samefile(daemon), 'unexpected running executables')
                for i, phase in enumerate(PHASES):
                    marker(context, i)
                    addr = ipaddress.ip_address(CLIENT_ECS[family][i % 2])
                    wire, row = exchange(RESOLVER, ABSENT if 'denial' in phase else LEAF, 0x4400 + i,
                                         options=ecs_option(addr, addr.max_prefixlen, 0))
                    answers, auth, extra = record_sections(wire)
                    edns, = [rr for rr in extra if rr.kind == 41]
                    replies.append(dict(row, ecs=parse_ecs_option(edns.data),
                                        signatures=signature_observations(wire, answers + auth)))
                marker(context, len(PHASES))
            pids = [authority.pid, resolver.pid]
            if collector:
                time.sleep(1.2)  # libfstrm flushes its last batch on the writer's flush interval.
        result = dict(family=family, scenario=scenario, observed=bool(collector), pids=pids,
                      namespace=os.readlink('/proc/self/ns/net'), outer=os.environ['TDNS_STALE_PARENT_NETNS'],
                      tls_control=control, replies=replies)
        if collector:
            stack.close()
            result['queries'] = read_tap(root / 'frames', root / 'schema')
        return result


def fixture_hashes():
    paths = [FIXTURE, *(PARENTS / name for name in ('root.zone', 'example.zone', 'example-bad-ds.zone'))]
    return {str(p.relative_to(ROOT)): sha256(p) for p in paths}


def ds_fields(path, owner):
    return [line.split()[4:] for line in path.read_text().splitlines() if line.split()[:4] == [owner, '60', 'IN', 'DS']]


def check_fixtures():
    _, ds = zone_anchor(FIXTURE.read_text())
    good, = ds_fields(PARENTS / 'example.zone', ZONE)
    bad, = ds_fields(PARENTS / 'example-bad-ds.zone', ZONE)
    require(good == ds.split() and bad[:3] == good[:3] and bad[-1][:-1] == good[-1][:-1]
            and bad[-1][-1] != good[-1][-1], 'algorithm-19 parent DS control differs')
    check_root_ds()


def check_root_ds():
    parent_keys = [line.split()[7] for line in (PARENTS / 'example.zone').read_text().splitlines()
                   if line.split()[:7] == ['example.', '60', 'IN', 'DNSKEY', '257', '3', '15']]
    key, = parent_keys
    key_wire = struct.pack('!HBB', 257, 3, 15) + base64.b64decode(key, validate=True)
    tag = sum(b << (8 if i % 2 == 0 else 0) for i, b in enumerate(key_wire))
    require(ds_fields(PARENTS / 'root.zone', 'example.') == [[str((tag + (tag >> 16)) & 65535), '15', '2',
            hashlib.sha256(wire_name('example.') + key_wire).hexdigest()]], 'root DS differs from parent key')


def check_replies(row):
    fixture = zone_signatures(FIXTURE.read_text(), ttl=60)
    for i, (phase, reply) in enumerate(zip(PHASES, row['replies'], strict=True)):
        denial = 'denial' in phase
        bogus = row['scenario'] == 'bad_ds' or (row['scenario'] == 'altered' and not denial)
        address = ipaddress.ip_address(CLIENT_ECS[row['family']][i % 2])
        require(reply['rcode'] == (2 if bogus else 3 if denial else 0) and reply['ad'] is (not bogus)
                and reply['aa'] is reply['tc'] is False and reply['ede'] == ([6] if bogus else [])
                and reply['addresses'] == ([] if bogus or denial else ['192.0.2.19'])
                and reply['answer_kinds'] == ([] if bogus or denial else [1, 46])
                and reply['authority_kinds'] == ([] if bogus else [6, 46, 46, 47] if denial else [2, 46]),
                f"{row['scenario']}/{phase}: invalid client DNSSEC disposition")
        proofs = [[47, 'full'], [6, 'condensed']] if denial else [[1, 'full'], [2, 'condensed']]
        require(reply['proofs'] == ([] if bogus else proofs) and reply['repeated_ladder_bytes'] == 0
                and 12 <= reply['bytes'] <= 65535, 'client proof encoding differs')
        sigs = reply['signatures']
        require(len(sigs) == len(reply['proofs']), 'missing client signature')
        for sig, (covered, form) in zip(sigs, reply['proofs'], strict=True):
            owner = LEAF if covered == 1 else ZONE
            require(sig == fixture[owner, covered, 46194, form == 'full'], 'client signature differs from fixture')
        require(reply['ecs'] == dict(family=1 if address.version == 4 else 2, address=str(address),
                                     source=address.max_prefixlen, scope=0), 'client ECS echo differs')


def check_queries(row):
    family = row['family']
    cap = 24 if family == 4 else 56
    subnet = ipaddress.ip_network((CLIENT_ECS[family][0], cap), strict=False)
    expected_ecs = dict(family=1 if family == 4 else 2, address=str(subnet.network_address), source=cap, scope=0)
    ports = set()
    for phase, events in zip(PHASES, row['queries'], strict=True):
        if phase.startswith('warm'):
            require(not events, 'warm cache read reached the authority')
            continue
        expected = {(LEAF[:-1], 1), ('mtl.example', 48), ('mtl.example', 43),
                    ('example', 48), ('example', 43), ('.', 48)}
        if phase == 'denial':
            expected = {(ABSENT[:-1], 1), ('mtl.example', 48)}
            if row['scenario'] == 'bad_ds':
                expected |= {(ABSENT[:-1], 2), ('mtl.example', 2), ('mtl.example', 43)}
        require({(e['owner'], e['kind']) for e in events} == expected
                and events[0]['kind'] == 1, 'authority chain or denial work differs')
        for event in events:
            require(event['source'] == SOURCE and type(event['port']) is int and 0 < event['port'] < 65536
                    and event['do'] is True, 'resolver source or DO differs')
            require(event['ecs'] == (None if event['kind'] in (43, 48) else expected_ecs),
                    'authority ECS prefix or validation query differs')
            ports.add(event['port'])
    require(len(ports) == 1, 'resolver did not reuse one DoT connection')


def schedule():
    return itertools.product((4, 6), CASES, (False, True), range(2))


def verify(record, *, require_current=True):
    commit = record['source_commit']
    require(re.fullmatch(r'[0-9a-f]{40}', commit), 'invalid MTL DoT capture commit')
    subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'], cwd=ROOT, check=True)
    validate_runtime_source(record['runtime_source'], ROOT, commit, require_current=require_current)
    check_fixtures()
    binaries = record['binary_sha256']
    tools_tree = subprocess.check_output(['git', 'rev-parse', f'{commit}:tools/reference'], cwd=ROOT, text=True).strip()
    require(record['case'] == 'S05-PQ-DNSSEC-002' and record['reference_tools_tree'] == tools_tree
            and record['nsd_commit'] == PINS['nsd'] and record['fixtures'] == fixture_hashes()
            and set(binaries) == {'daemon', 'stock', 'observer', 'collector', 'protoc'}
            and all(re.fullmatch(r'[0-9a-f]{64}', value) for value in binaries.values())
            and binaries['stock'] != binaries['observer'], 'MTL DoT capture provenance differs')
    pids, controls, sequences = set(), {}, {}
    for (family, scenario, observed, _), row in zip(schedule(), record['trials'], strict=True):
        require((row['family'], row['scenario']) == (family, scenario) and row['observed'] is observed
                and all(re.fullmatch(r'net:\[[0-9]+\]', row[k]) for k in ('namespace', 'outer'))
                and row['namespace'] != row['outer'] and len(row['pids']) == 2, 'trial identity differs')
        for pid in row['pids']:
            require(type(pid) is int and pid > 0 and pid not in pids, 'reused trial process')
            pids.add(pid)
        require(row['tls_control'] == dict(protocol='TLSv1.3', group=HYBRID, alpn='dot', verification='0 (ok)'),
                'native DoT negotiation differs')
        check_replies(row)
        key = family, scenario
        require(controls.setdefault(key, row['replies']) == row['replies'], 'stock or repeat replies differ')
        require(('queries' in row) is observed, 'missing or unexpected dnstap observation')
        if observed:
            check_queries(row)
            sequence = [[(e['owner'], e['kind']) for e in stage] for stage in row['queries']]
            require(sequences.setdefault(key, sequence) == sequence, 'independent dnstap query order differs')


def build_fixture_daemon():
    artifacts = subprocess.check_output(['cargo', '+1.99.1', 'build', '--locked', '--offline', '-p', 'tdnsd',
        '--features', 'tdns-resolver/fixture-roots', '--message-format=json'], cwd=ROOT, text=True)
    daemon, = [Path(row['executable']) for row in map(json.loads, artifacts.splitlines())
               if row.get('executable') and row['target']['name'] == 'tdnsd']
    return daemon


def check_nsd_build(path, *, observed):
    directory = path.parent
    revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=directory, text=True).strip()
    require(revision == PINS['nsd'], 'unexpected NSD revision')
    subprocess.run(['git', 'diff', '--quiet', 'HEAD', '--', '*.h', '*.c', '*.proto'], cwd=directory, check=True)
    config = (directory / 'config.h').read_text().splitlines()
    require(('#define USE_DNSTAP 1' in config) is observed
            and '#define MTL_MODE_FULL_CODE 65050' in config, 'NSD build options differ')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for role in ('stock', 'observer', 'collector', 'protoc'):
        parser.add_argument('--' + role, required=True, type=lambda s: Path(s).resolve())
    parser.add_argument('--daemon', type=Path, help=argparse.SUPPRESS)
    parser.add_argument('--family', choices=(4, 6), type=int)
    parser.add_argument('--scenario', choices=CASES)
    parser.add_argument('--observed', action='store_true')
    args = parser.parse_args()
    if args.daemon:
        print(json.dumps(trial(args.observer if args.observed else args.stock, args.daemon.resolve(),
                               args.family, args.scenario, args.collector if args.observed else None, args.protoc)))
        return
    inputs = ['tools/reference', str(PARENTS.relative_to(ROOT)), str(FIXTURE.relative_to(ROOT))]
    commit = clean_source(inputs)
    snapshot = capture_runtime_source(ROOT, commit)
    daemon = build_fixture_daemon()
    bins = {k: getattr(args, k) for k in ('stock', 'observer', 'collector', 'protoc')}
    for role in ('stock', 'observer'):
        check_nsd_build(bins[role], observed=role == 'observer')
    digests = {k: sha256(v) for k, v in dict(bins, daemon=daemon).items()}
    common = [sys.executable, '-B', __file__, '--daemon', str(daemon)]
    for k, path in bins.items():
        common.extend(['--' + k, str(path)])
    trials = []
    for family, scenario, observed, _ in schedule():
        cmd = ['unshare', '--user', '--map-root-user', '--net', '--', *common, '--family', str(family), '--scenario', scenario]
        if observed:
            cmd.append('--observed')
        raw = subprocess.check_output(cmd, timeout=30, env=dict(os.environ,
            TDNS_STALE_PARENT_NETNS=os.readlink('/proc/self/ns/net')))
        trials.append(json.loads(raw))
    require(clean_source(inputs) == commit and digests == {k: sha256(v) for k, v in dict(bins, daemon=daemon).items()},
            'sources or binaries changed during capture')
    record = dict(case='S05-PQ-DNSSEC-002', source_commit=commit, nsd_commit=PINS['nsd'],
                  runtime_source=snapshot, fixtures=fixture_hashes(), binary_sha256=digests, trials=trials,
                  reference_tools_tree=subprocess.check_output(['git', 'rev-parse', f'{commit}:tools/reference'],
                                                              cwd=ROOT, text=True).strip())
    verify(record)
    print(json.dumps(record, indent=2))


if __name__ == '__main__':
    main()
