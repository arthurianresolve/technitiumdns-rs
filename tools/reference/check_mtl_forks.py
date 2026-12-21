"""Loopback S05/S06 interoperability with the VeriSign MTL research forks."""

import argparse
import base64
import hashlib
import ipaddress
import json
import os
import re
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile

from check_bind_ipv6_forwarding import service
from check_bind_parent_ds import ROOT, sha256, tcp_exchange, wait_port
from compare_policy_lists import require
from policy_report_wire import read_name, record_sections, report_text
from runtime_source import capture_runtime_source, validate_runtime_source
from replay_native_stale_referral import require_isolated_namespace

ZONE = 'mtl.example.'
LEAF = 'www.' + ZONE
SECOND = 'second.' + ZONE
ABSENT = 'absent.' + ZONE
FIXTURE = ROOT / 'evidence/s05/fixtures/q044-mtl-nsd/signed.zone'
NSD = ('127.0.0.19', 18553)
SIGTAG = 65050
CLIENTS = ('rust', 'unbound', 'unbound-tag')
PINS = {
    'nsd': 'a1b7e6262d8e4cfd6062aa5919e9c34b12ddc427',
    'unbound': 'c2ba24792aaa93c0f090873a0c856fa4f4666c9f',
}


def wire_name(name):
    return b''.join(bytes([len(label)]) + label.encode('ascii') for label in name.rstrip('.').split('.')) + b'\0'


def exchange(endpoint, name, ident, *, kind=1, tag=None, udp=False, options=b''):
    option = options if tag is None else options + struct.pack('!HH', SIGTAG, len(tag)) + tag
    query = (struct.pack('!6H', ident, 0x0100, 1, 0, 0, 1) + wire_name(name) + struct.pack('!HH', kind, 1)
             + struct.pack('!BHHIH', 0, 41, 1232, 0x8000, len(option)) + option)
    if udp:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(4)
            client.connect(endpoint)
            client.send(query)
            reply = client.recv(65535)
    else:
        reply = tcp_exchange(endpoint, query)
    response_id, flags, questions = struct.unpack_from('!HHH', reply)
    qname, end = read_name(reply, 12)
    require(response_id == ident and flags & 0x8000 and questions == 1 and qname + '.' == name
            and reply[end:end + 4] == struct.pack('!HH', kind, 1), 'DNS reply correlation differs')
    answers, auth, extra = record_sections(reply)
    require(all(rr.owner == name.rstrip('.') and rr.dns_class == 1 for rr in answers),
            'answer owner or class differs')
    _, errors = report_text((), [(rr.kind, rr.ttl, rr.data) for rr in extra])
    proofs = []
    ladders = set()
    repeated_bytes = 0
    for rr in answers + auth:
        if rr.kind == 46:
            covered = struct.unpack_from('!H', rr.data)[0]
            raw, size = path_bytes(reply, rr)
            ladder = raw[size:]
            proofs.append([covered, 'full' if ladder else 'condensed'])
            if ladder and ladder in ladders:
                repeated_bytes += len(ladder)
            ladders.add(ladder)
    return reply, dict(rcode=flags & 15, ad=bool(flags & 32), aa=bool(flags & 1024), tc=bool(flags & 512),
                       addresses=[str(ipaddress.IPv4Address(rr.data)) for rr in answers if rr.kind == 1],
                       answer_kinds=sorted(rr.kind for rr in answers), authority_kinds=sorted(rr.kind for rr in auth),
                       proofs=proofs, bytes=len(reply), repeated_ladder_bytes=repeated_bytes,
                       ede=[item['code'] for item in errors])


def path_bytes(reply, sig):
    signer, offset = read_name(reply, sig.offset + 18)
    require(signer + '.' == ZONE and sig.data[2] == 19, 'wrong signer or signature algorithm')
    raw = reply[offset:sig.offset + len(sig.data)]
    # draft-07 section 2.2: flags, SID, randomizer, three indices, sibling
    # count, then 16 bytes per sibling. A full signature appends a ladder.
    siblings, = struct.unpack_from('!H', raw, 74)
    size = 76 + 16 * siblings
    require(len(raw) >= size, 'short authentication path')
    return raw, size


def address_signature(reply):
    sig, = [rr for rr in record_sections(reply)[0] if rr.kind == 46 and rr.data[:2] == b'\0\1']
    return path_bytes(reply, sig)


def probe_authority():
    _, truncated = exchange(NSD, LEAF, 100, udp=True)
    full_wire, full = exchange(NSD, LEAF, 101)
    full_sig, size = address_signature(full_wire)
    require(len(full_sig) > size and full_sig[2:34] == full_sig[size + 2:size + 34],
            'missing full ladder in no-option reply')
    index = full_sig[50:58]
    matched = full_sig[2:34] + index
    other = bytes([matched[0] ^ 1]) + matched[1:]
    lengths = {}
    for i, (label, tag) in enumerate([('empty', b''), ('other', other), ('matching', matched)]):
        wire, result = exchange(NSD, LEAF, 102 + i, tag=tag)
        require(all(result[field] == full[field] for field in full if field not in ('proofs', 'bytes', 'repeated_ladder_bytes')),
                f'{label} SigTag changed answer')
        sig, _ = address_signature(wire)
        require(sig == (full_sig[:size] if label == 'matching' else full_sig), f'{label} SigTag ladder differs')
        lengths[label] = len(sig)
    return dict(udp=truncated, tcp=full, full=len(full_sig), condensed=size, returned=lengths)


def rust_command(root, daemon, anchor, ds):
    route = dict(zone=ZONE, address=f'{NSD[0]}:{NSD[1]}', validate=True, trust_anchor=' '.join(anchor))
    parent = dict(origin='example.', primary='ns.example.', serial=1, records=[
        dict(name=ZONE, type='NS', value='ns.' + ZONE, ttl=60),
        dict(name='ns.' + ZONE, type='A', value=NSD[0], ttl=60),
        dict(name=ZONE, type='DS', value=ds, ttl=60)])
    (root / 'resolver.json').write_text(json.dumps(dict(views=[dict(
        clients='127.0.0.0/8', default=dict(mode='udp', address='127.0.0.1:9', validate=True),
        require_pq_dnssec=True, delegations=[route])])))
    (root / 'parent.json').write_text(json.dumps(dict(generation=1, zones=[parent])))
    return [daemon, '--admin-listen', '127.0.0.1:0', '--dns-listen', '127.0.0.1:18554',
               '--resolver-config', 'resolver.json', '--authority-config', 'parent.json']


def unbound_command(root, unbound, anchor, tag_enabled, *, downstream=False, port=18554):
    if downstream:
        upstream = f"""forward-zone:
    name: "{ZONE}"
    forward-addr: 127.0.0.1@18554
    forward-tcp-upstream: yes"""
    else:
        upstream = f"""stub-zone:
    name: "{ZONE}"
    stub-addr: {NSD[0]}@{NSD[1]}"""
    (root / 'unbound.conf').write_text(f'''server:
    interface: 127.0.0.1@{port}
    username: ""
    chroot: ""
    directory: "{root}"
    pidfile: "{root}/unbound.pid"
    use-syslog: no
    do-not-query-localhost: no
    do-ip6: no
    local-zone: "example." nodefault
    trust-anchor: "{ZONE} IN DNSKEY {' '.join(anchor)}"
    enable-edns-sigtag-mtl: {'yes' if tag_enabled else 'no'}
{upstream}
''')
    return [unbound, '-d', '-c', 'unbound.conf']


def downstream_trial(root, binary, anchor, *, wrong_anchor):
    if wrong_anchor:
        key = bytearray(base64.b64decode(anchor[3], validate=True))
        key[-1] ^= 1
        anchor = [*anchor[:3], base64.b64encode(key).decode('ascii')]
    command = unbound_command(root, binary, anchor, False, downstream=True, port=18555)
    endpoint = ('127.0.0.1', 18555)
    with service(command, root, root / 'downstream.log', os.environ) as resolver:
        wait_port(endpoint, resolver)
        require(Path(f'/proc/{resolver.pid}/exe').samefile(binary), 'wrong downstream executable')
        replies = [exchange(endpoint, name, 500 + i)[1]
                   for i, name in enumerate((ABSENT, ABSENT, SECOND))]
        return dict(pid=resolver.pid, wrong_anchor=wrong_anchor, replies=replies)


def zone_anchor(zone):
    records = [line.partition(';')[0].split() for line in zone.splitlines()]
    anchor, = [rr[4:] for rr in records if rr[2:7] == ['IN', 'DNSKEY', '257', '3', '19']]
    key = struct.pack('!HBB', 257, 3, 19) + base64.b64decode(anchor[3], validate=True)
    words = sum(value << (8 if i % 2 == 0 else 0) for i, value in enumerate(key))
    ds = f'{(words + (words >> 16)) & 65535} 19 2 ' + hashlib.sha256(wire_name(ZONE) + key).hexdigest()
    return anchor, ds


def nsd_command(root, nsd):
    (root / 'nsd.conf').write_text(f'''server:
    ip-address: {NSD[0]}@{NSD[1]}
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
zone:
    name: "{ZONE}"
    zonefile: "signed.zone"
''')
    return [nsd, '-d', '-c', 'nsd.conf']


def trial(args):
    require_isolated_namespace()
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        zone = FIXTURE.read_text()
        anchor, ds = zone_anchor(zone)
        if args.altered:
            require(zone.count('192.0.2.19') == 1, 'unexpected A record fixture')
            zone = zone.replace('192.0.2.19', '192.0.2.99')
        (root / 'signed.zone').write_text(zone)
        with service(nsd_command(root, args.nsd), root, root / 'nsd.log', os.environ) as nsd:
            wait_port(NSD, nsd)
            authority = probe_authority()
            endpoint = ('127.0.0.1', 18554)
            command = (rust_command(root, args.daemon, anchor, ds) if args.child == 'rust'
                       else unbound_command(root, args.unbound, anchor, args.child == 'unbound-tag'))
            with service(command, root, root / 'resolver.log', os.environ) as resolver:
                wait_port(endpoint, resolver)
                require(Path(f'/proc/{nsd.pid}/exe').samefile(args.nsd)
                        and Path(f'/proc/{resolver.pid}/exe').samefile(command[0]),
                        'running executable differs from configured peer')
                replies = [exchange(endpoint, name, 400 + i)[1]
                           for i, name in enumerate((LEAF, LEAF, SECOND, ABSENT, ABSENT))]
                result = dict(client=args.child, altered=args.altered, pids=[nsd.pid, resolver.pid],
                              namespace=os.readlink('/proc/self/ns/net'),
                              outer_namespace=os.environ['TDNS_STALE_PARENT_NETNS'],
                              authority=authority, replies=replies)
                if args.child == 'rust':
                    _, result['denial_udp'] = exchange(endpoint, ABSENT, 600, udp=True)
                    result['downstream'] = [downstream_trial(root, args.unbound, anchor, wrong_anchor=wrong)
                                            for wrong in (False, True)]
                return result


def check_downstream(row, pids):
    udp = row['denial_udp']
    require(udp['tc'] is True and udp['rcode'] == 3 and 12 <= udp['bytes'] <= 1232
            and not udp['proofs'] and not udp['authority_kinds'], 'truncated denial retained a proof')
    for observer, wrong in zip(row['downstream'], (False, True), strict=True):
        pid = observer['pid']
        require(type(pid) is int and pid > 0 and pid not in pids and observer['wrong_anchor'] is wrong,
                'wrong downstream anchor or process identity')
        pids.add(pid)
        for reply, denial in zip(observer['replies'], (True, True, False), strict=True):
            require(reply['ad'] is (not wrong) and reply['aa'] is False and reply['tc'] is False
                    and reply['rcode'] == (2 if wrong else 3 if denial else 0)
                    and reply['addresses'] == ([] if wrong or denial else ['192.0.2.20'])
                    and reply['proofs'] == ([] if wrong else [[47, 'full'], [6, 'condensed']]
                                            if denial else [[1, 'full']])
                    and reply['repeated_ladder_bytes'] == 0, 'downstream validation differs')
        require(observer['replies'][0] == observer['replies'][1], 'downstream repeat differs')


def check_trials(trials, *, compact=False):
    pids = set()
    profiles = [(client, altered) for client in CLIENTS for altered in (False, True) for _ in range(2)]
    for row, (client, altered) in zip(trials, profiles, strict=True):
        require(row['client'] == client and row['altered'] is altered, 'fork replay profile differs')
        require(all(re.fullmatch(r'net:\[[0-9]+\]', row[k]) for k in ('namespace', 'outer_namespace'))
                and row['namespace'] != row['outer_namespace'], 'fork replay requires isolated namespace')
        require(len(row['pids']) == 2, 'missing peer or resolver process')
        for pid in row['pids']:
            require(type(pid) is int and pid > 0 and pid not in pids, 'reused peer or resolver process')
            pids.add(pid)
        probe = row['authority']
        full, condensed = probe['full'], probe['condensed']
        require(type(condensed) is int and type(full) is int and 76 <= condensed < full <= 65535
                and probe['returned'] == dict(empty=full, other=full, matching=condensed),
                'NSD full or matching SigTag form differs')
        udp, tcp = probe['udp'], probe['tcp']
        require(udp['tc'] is True and udp['bytes'] <= 1232 and udp['rcode'] == 0
                and udp['aa'] is True and not udp['addresses']
                and tcp['tc'] is False and tcp['aa'] is True and tcp['rcode'] == 0
                and tcp['addresses'] == ['192.0.2.99' if altered else '192.0.2.19']
                and tcp['proofs'] == [[1, 'full'], [2, 'condensed']],
                'authoritative truncation, recovery or signed answer differs')
        for i, reply in enumerate(row['replies']):
            bogus = altered and i < 2
            denial = i >= 3
            valid_a = not (bogus or denial)
            require(reply['ad'] is (not bogus) and reply['aa'] is False and reply['tc'] is False
                    and reply['rcode'] == (2 if bogus else 3 if denial else 0)
                    and reply['ede'] == ([6] if bogus and client == 'rust' else [])
                    and reply['addresses'] == (['192.0.2.20' if i == 2 else '192.0.2.19'] if valid_a else [])
                    and reply['answer_kinds'] == ([1, 46] if valid_a else [])
                    and reply['authority_kinds'] == ([6, 46, 46, 47] if denial else []),
                    'client validation or denial differs')
            duplicate = denial and client == 'rust' and not compact
            if denial:
                form = 'full' if duplicate else 'condensed'
                proofs = [[47, 'full'], [6, form]]
            else:
                proofs = [[1, 'full']] if valid_a else []
            require(reply['proofs'] == proofs and type(reply['bytes']) is int
                    and 12 <= reply['bytes'] <= 65535 and reply['repeated_ladder_bytes'] ==
                    (full - condensed if duplicate else 0),
                    'client proof encoding or repeated ladder differs')
        if compact and client == 'rust':
            check_downstream(row, pids)
        replies = row['replies']
        require(len(replies) == 5 and replies[0] == replies[1] and replies[3] == replies[4],
                'warm outcomes or client phase count differs')
    for first, repeat in zip(trials[::2], trials[1::2], strict=True):
        require(first['authority'] == repeat['authority'] and first['replies'] == repeat['replies'],
                'independent authority or client outcomes differ')


def verify(record, *, compact=False, require_current=True):
    commit = record['source_commit']
    require(record['case'] == 'S05-PQ-DNSSEC-001' and re.fullmatch(r'[0-9a-f]{40}', commit),
            'fork replay case or commit differs')
    subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'], cwd=ROOT, check=True)
    validate_runtime_source(record['runtime_source'], ROOT, commit, require_current=require_current)
    tools_tree = subprocess.check_output(['git', 'rev-parse', f'{commit}:tools/reference'],
                                         cwd=ROOT, text=True).strip()
    require(record['reference_tools_tree'] == tools_tree and record['fixture_sha256'] == sha256(FIXTURE)
            and record['fork_sources'] == PINS
            and set(record['binary_sha256']) == {'nsd', 'unbound', 'daemon'}
            and all(re.fullmatch(r'[0-9a-f]{64}', digest) for digest in record['binary_sha256'].values()),
            'fork replay build or fixture differs')
    check_trials(record['trials'], compact=compact)


def clean_source(inputs):
    require(not subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=all', '--', *inputs],
                                        cwd=ROOT), 'commit measured tools and fixture first')
    return subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()


def build_binaries(nsd, unbound):
    output = subprocess.check_output(['cargo', '+1.99.1', 'build', '--locked', '--offline',
                                      '-p', 'tdnsd', '--message-format=json'], cwd=ROOT, text=True)
    binary, = [r['executable'] for r in map(json.loads, output.splitlines())
               if r.get('executable') and r['target']['name'] == 'tdnsd']
    binaries = dict(nsd=nsd, unbound=unbound, daemon=Path(binary))
    for role, pin in PINS.items():
        # Use the binary in the build tree. Autoconf regenerates build inputs.
        directory = binaries[role].parent
        revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=directory, text=True).strip()
        require(revision == pin, f'{role} source differs from the intended fork')
        subprocess.run(['git', 'diff', '--quiet', 'HEAD', '--', '*.c', '*.h'], cwd=directory, check=True)
    return binaries


def capture(args):
    inputs = ['tools/reference', str(FIXTURE.relative_to(ROOT))]
    commit = clean_source(inputs)
    snapshot = capture_runtime_source(ROOT, commit)
    binaries = build_binaries(args.nsd, args.unbound)
    record = dict(case='S05-PQ-DNSSEC-001', source_commit=commit, runtime_source=snapshot,
                  reference_tools_tree=subprocess.check_output(
                      ['git', 'rev-parse', f'{commit}:tools/reference'], cwd=ROOT, text=True).strip(),
                  fork_sources=PINS, binary_sha256={k: sha256(v) for k, v in binaries.items()},
                  fixture_sha256=sha256(FIXTURE), trials=[])
    for client in CLIENTS:
        for altered in (False, True):
            for _ in range(2):
                command = ['unshare', '--user', '--map-root-user', '--net', '--', sys.executable,
                           '-B', __file__, '--child', client]
                for role, binary in binaries.items():
                    command.extend(['--' + role, binary])
                if altered:
                    command.append('--altered')
                output = subprocess.check_output(command, timeout=30, env=dict(
                    os.environ, TDNS_STALE_PARENT_NETNS=os.readlink('/proc/self/ns/net')))
                record['trials'].append(json.loads(output))
    require(clean_source(inputs) == commit and {k: sha256(v) for k, v in binaries.items()} == record['binary_sha256'],
            'capture revision or binaries changed during replay')
    verify(record, compact=True)
    return record


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for role in PINS:
        parser.add_argument('--' + role, type=lambda s: Path(s).resolve(), required=True)
    parser.add_argument('--daemon', type=lambda s: Path(s).resolve(), help=argparse.SUPPRESS)
    parser.add_argument('--child', choices=CLIENTS)
    parser.add_argument('--altered', action='store_true')
    args = parser.parse_args()
    require(bool(args.child) == bool(args.daemon) and (args.child is not None or not args.altered), 'invalid capture arguments')
    print(json.dumps(trial(args) if args.child else capture(args), indent=2))
