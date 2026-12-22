"""S05-PQ-DNSSEC-001/002 and Q031: forward signed zones to BIND over IPv6 DoT/DoH."""

import argparse
import base64
import contextlib
import ipaddress
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

from check_bind_parent_ds import FIXTURES, ROOT, SCENARIOS, query_wire, sha256, tcp_exchange, wait_port
from compare_policy_lists import require
from compare_resolver_ecs_wire import ecs_option
from policy_report_wire import read_name, record_sections, report_text
from replay_daemon_dnssec import certificates
from replay_native_ecs_private import parse_ecs_option
from replay_native_stale_referral import require_isolated_namespace
from runtime_source import capture_runtime_source, validate_runtime_source

HOST = 'peer.lab.example.com'
SOURCE = '2001:db8::22'
PEER = '::1'
NAME = 'www.example.test'
MODES = ('tls', 'https')
HYBRID = 'X25519MLKEM768'
PROFILES = [(scenario, strict, HYBRID, True) for scenario in SCENARIOS for strict in (False, True)]
PROFILES += [('valid', False, 'X25519', False), ('valid', False, 'X25519', True)]
# A second host in the same capped subnet must receive its own ECS echo.
CLIENT_ECS = {4: ('198.51.100.17', '198.51.100.91'), 6: ('2001:db8:1:101::17', '2001:db8:1:1fa::91')}
CAPPED_ECS = {4: '198.51.100.0/24/0', 6: '2001:db8:1:100::/56/0'}
QUERY_LINE = re.compile(r'client (?:@\S+ )?(\S+)#(\d+) \(.*?\): query: (\S+) IN (\S+) \S+ \(([^)]+)\)(?: \[ECS ([^\]]+)\])?$')
PAIRED_PROFILES = [(scenario, first_strict, HYBRID, True)
                   for scenario in ('valid', 'mixed_bad_pq', 'pqonly_bad_pq') for first_strict in (False, True)]
VIEW_CLIENTS = {False: '2001:db8::31', True: '2001:db8::32'}
BASE_CHAIN = {(NAME, 'A'), ('example.test', 'DNSKEY'), ('example.test', 'DS'),
              ('test', 'DNSKEY'), ('test', 'DS'), ('.', 'DNSKEY')}


@contextlib.contextmanager
def service(command, folder, log, env):
    with log.open('w') as stream, subprocess.Popen(
        command, cwd=folder, env=env, stdout=stream, stderr=subprocess.STDOUT,
    ) as process:
        try:
            yield process
        except Exception:
            print(log.read_text()[-4000:], file=sys.stderr)
            raise
        finally:
            process.terminate()
            try:
                process.wait(timeout=4)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def peer_queries(path, ecs_family=None):
    lines = [line for line in path.read_text().splitlines() if ': query: ' in line]
    rows = []
    for line in lines:
        match = QUERY_LINE.search(line)
        require(match is not None, f'unrecognized BIND query log: {line}')
        source, port, name, kind, listener, subnet = match.groups()
        require(source == SOURCE and listener == PEER + '#8854', f'unexpected BIND socket: {line}')
        require(ecs_family is not None or subnet is None, 'unexpected BIND ECS option')
        query = (source, port, listener, name, kind)
        rows.append(query if ecs_family is None else (*query, subnet))
    return rows


def tls_control(root, mode, group, *, endpoint=f'[{PEER}]:8854'):
    alpn = 'h2' if mode == 'https' else 'dot'
    cmd = ['openssl', 's_client', '-connect', endpoint, '-servername', HOST,
           '-verify_hostname', HOST, '-verify_return_error', '-CAfile', str(root / 'ca.crt'),
           '-tls1_3', '-groups', group, '-alpn', alpn]
    output = subprocess.run(cmd, input='', text=True, capture_output=True, timeout=4, check=True).stdout
    fields = {}
    group_label = 'Peer Temp Key' if group == 'X25519' else 'Negotiated TLS1.3 group'
    for key in ('Protocol', group_label, 'ALPN protocol', 'Verify return code'):
        match = re.search(r'^\s*' + re.escape(key) + r':\s*([^\n]+)', output, re.MULTILINE)
        require(match is not None, f'missing OpenSSL control field: {key}')
        fields[key] = match[1].strip()
    return dict(protocol=fields['Protocol'], group=fields[group_label].split(',')[0],
                alpn=fields['ALPN protocol'], verification=fields['Verify return code'])


def client_lookup(identifier, client_ecs=None, *, source=None):
    options = b''
    if client_ecs is not None:
        address = ipaddress.ip_address(client_ecs)
        options = ecs_option(address, address.max_prefixlen, 0)
    packet = query_wire(identifier, False, options=options)
    wire = tcp_exchange(('::1', 15354), packet, source=(source, 0) if source else None)
    ident, flags, questions = struct.unpack_from('!HHH', wire)
    owner, end = read_name(wire, 12)
    require(ident == identifier and flags & 0xFFD0 == 0x8180 and questions == 1
            and owner == NAME and wire[end:end + 4] == struct.pack('!HH', 1, 1),
            'client header or question differs')
    answers, authority, extra = record_sections(wire)
    require(not authority and len(extra) == 1 and extra[0].kind == 41
            and all(rr.owner == NAME and rr.dns_class == 1 for rr in answers),
            'client reply sections differ')
    _, errors = report_text((), [(41, extra[0].ttl, extra[0].data)])
    signatures, addresses = [], []
    for rr in answers:
        require(0 < rr.ttl <= 60, 'answer TTL outside fixture range')
        if rr.kind == 1:
            addresses.append(str(ipaddress.IPv4Address(rr.data)))
        else:
            require(rr.kind == 46 and rr.data[:2] == b'\x00\x01', 'unexpected answer record')
            signatures.append(rr.data[2])
    result = dict(rcode=flags & 15, ad=bool(flags & 32), addresses=addresses,
                  signatures=sorted(signatures), ede=[item['code'] for item in errors])
    subnet = parse_ecs_option(extra[0].data)
    if client_ecs is not None:
        result['ecs'] = subnet
    else:
        require(subnet is None, 'unexpected client ECS echo')
    return result


def paired_reads(named_log, ecs_family, first_strict):
    reads, previous = [], []
    for phase, address in zip(('cold', 'warm'), CLIENT_ECS[ecs_family], strict=True):
        for strict in (first_strict, not first_strict):
            source = VIEW_CLIENTS[strict]
            reply = client_lookup(0x4420 + len(reads), address, source=source)
            queries = peer_queries(named_log, ecs_family)
            require(queries[:len(previous)] == previous, 'BIND query log changed between view reads')
            reads.append(dict(phase=phase, strict=strict, source=source, client_ecs=address, reply=reply,
                              queries=[row[3:] for row in queries[len(previous):]]))
            previous = queries
    return dict(reads=reads), previous


def trial(named, daemon, mode, scenario, strict, group, require_hybrid, ecs_family=None,
          paired=False, observe_cache=False):
    require_isolated_namespace()
    subprocess.run(['ip', '-6', 'addr', 'add', SOURCE + '/128', 'dev', 'lo', 'nodad'], check=True)
    if paired:
        for source in VIEW_CLIENTS.values():
            subprocess.run(['ip', '-6', 'addr', 'add', source + '/128', 'dev', 'lo', 'nodad'], check=True)
    spec = json.loads((FIXTURES / 'manifest.json').read_bytes())
    with tempfile.TemporaryDirectory() as path:
        root = Path(path)
        env = certificates(root)
        subprocess.run(['openssl', 'x509', '-inform', 'DER', '-in', 'cert.der', '-out', 'cert.pem'],
                       cwd=root, check=True)
        (root / 'openssl.cnf').write_text(
            'openssl_conf = init\n[init]\nssl_conf = config\n[config]\nsystem_default = tls\n'
            f'[tls]\nGroups = {group}\n')
        zones = []
        for origin, key in zip(('.', 'test.', 'example.test.'), spec['scenarios'][scenario], strict=True):
            fixture = FIXTURES / spec['zones'][key]
            zones.append(f'zone "{origin}" {{ type primary; file "{fixture}"; }};')
        http = ' http default' if mode == 'https' else ''
        (root / 'named.conf').write_text(f'''
tls local-tls {{ cert-file "{root}/cert.pem"; key-file "{root}/leaf.key"; protocols {{ TLSv1.3; }}; }};
options {{
    directory "{root}"; listen-on {{ none; }};
    listen-on-v6 port 8854 tls local-tls{http} {{ {PEER}; }};
    allow-query {{ {SOURCE}; }}; recursion no; dnssec-validation no; querylog yes;
    pid-file "{root}/named.pid"; session-keyfile "{root}/session.key";
}};
controls {{}};
''' + '\n'.join(zones))
        route = dict(mode=mode, address=f'[{PEER}]:8854', source=SOURCE, tls_name=HOST,
                     validate=True, fixture_key=list(base64.b64decode(spec['root_anchor_base64'])))
        route['ecs'] = ecs_family is not None
        clients = VIEW_CLIENTS.items() if paired else [(strict, '::1')]
        views = [dict(clients=client + '/128', default=route, require_pq_dnssec=policy)
                 for policy, client in clients]
        (root / 'resolver.json').write_text(json.dumps(dict(views=views)))
        named_log = root / 'named.log'
        with service([named, '-g', '-n', '1', '-c', 'named.conf'], root, named_log,
                     dict(env, OPENSSL_CONF=str(root / 'openssl.cnf'))) as server:
            wait_port((PEER, 8854), server)
            control = tls_control(root, mode, group)
            args = [daemon, '--admin-listen', '[::1]:0', '--dns-listen', '[::1]:15354',
                    '--resolver-config', 'resolver.json']
            if require_hybrid:
                args.append('--tls-require-hybrid')
            with service(args, root, root / 'daemon.log', env) as resolver:
                wait_port(('::1', 15354), resolver)
                require(Path(f'/proc/{server.pid}/exe').samefile(named)
                        and Path(f'/proc/{resolver.pid}/exe').samefile(daemon),
                        'running executables differ from build')
                if paired:
                    result, repeat = paired_reads(named_log, ecs_family, strict)
                else:
                    cold_client, warm_client = CLIENT_ECS[ecs_family] if ecs_family else (None, None)
                    cold = client_lookup(0x4410, cold_client)
                    queries = peer_queries(named_log, ecs_family)
                    warm = client_lookup(0x4411, warm_client)
                    repeat = peer_queries(named_log, ecs_family)
                    require(repeat[:len(queries)] == queries, 'BIND query log changed between reads')
                    result = dict(cold=cold, warm=warm, cold_queries=[r[3:] for r in queries],
                                  warm_queries=[r[3:] for r in repeat[len(queries):]])
            if observe_cache:
                marker = 'synthetic-bind-ecs-cache '
                result['cache'] = [json.loads(line.removeprefix(marker))
                                   for line in (root / 'daemon.log').read_text().splitlines()
                                   if line.startswith(marker)]
            return dict(mode=mode, scenario=scenario, strict=strict, peer_group=group,
                        require_hybrid=require_hybrid, named_pid=server.pid,
                        daemon_pid=resolver.pid, namespace=os.readlink('/proc/self/ns/net'),
                        outer_namespace=os.environ['TDNS_STALE_PARENT_NETNS'], tls_control=control,
                        sources=sorted({row[0] for row in repeat}), connections=len({r[:2] for r in repeat}),
                        listeners=sorted({row[2] for row in repeat}), **result)


def check_reply(reply, scenario, strict, transport_failure, client_ecs):
    bogus = scenario in ('bad_ds', 'bad_leaf') or (strict and scenario in ('mixed_bad_pq', 'pqonly_bad_pq'))
    if transport_failure or bogus:
        expected = dict(rcode=2, ad=False, addresses=[], signatures=[], ede=[6] if bogus else [])
    else:
        expected = dict(rcode=0, ad=True, addresses=['192.0.2.81'],
                        signatures=[18] if scenario == 'valid' else [15, 18], ede=[])
    if client_ecs is not None:
        addr = ipaddress.ip_address(client_ecs)
        expected['ecs'] = dict(address=str(addr), family=1 if addr.version == 4 else 2,
                               source=addr.max_prefixlen, scope=0)
    require(json.dumps(reply, sort_keys=True) == json.dumps(expected, sort_keys=True),
            f'{scenario}/strict={strict}: client outcome differs')


def check_queries(cold, warm, ecs_family, transport_failure):
    if ecs_family is not None:
        for name, kind, subnet in cold:
            require(subnet == (CAPPED_ECS[ecs_family] if (name, kind) == (NAME, 'A') else None),
                    'BIND upstream ECS prefix or validation query differs')
        cold = [q[:2] for q in cold]
    require({tuple(q) for q in cold} == (set() if transport_failure else BASE_CHAIN)
            and warm == [], 'cold chain or warm peer work differs')


def check_reads(trial, ecs_family, paired, transport_failure):
    addresses = CLIENT_ECS[ecs_family] if ecs_family is not None else (None, None)
    if paired:
        policies = (trial['strict'], not trial['strict'])
        schedule = [(phase, policy, addr) for phase, addr in zip(('cold', 'warm'), addresses, strict=True)
                    for policy in policies]
        cold_queries = {}
        for (phase, strict, addr), read in zip(schedule, trial['reads'], strict=True):
            require(read['phase'] == phase and read['strict'] is strict and read['client_ecs'] == addr
                    and read['source'] == VIEW_CLIENTS[strict], 'view schedule, source or client ECS differs')
            check_reply(read['reply'], trial['scenario'], strict, transport_failure, addr)
            if phase == 'cold':
                cold_queries[strict] = read['queries']
            else:
                check_queries(cold_queries[strict], read['queries'], ecs_family, transport_failure)
        return
    for phase, addr in zip(('cold', 'warm'), addresses, strict=True):
        check_reply(trial[phase], trial['scenario'], trial['strict'], transport_failure, addr)
    check_queries(trial['cold_queries'], trial['warm_queries'], ecs_family, transport_failure)


def check_trials(trials, ecs_family=None, *, paired=False):
    require(ecs_family in (None, 4, 6), 'unexpected client ECS family')
    profiles = PAIRED_PROFILES if paired else PROFILES
    expected = [(mode, scenario, strict, group, hybrid) for mode in MODES
                for scenario, strict, group, hybrid in profiles for _ in range(2)]
    pids = set()
    for trial, profile in zip(trials, expected, strict=True):
        mode, scenario, strict, group, hybrid = profile
        require((trial['mode'], trial['scenario'], trial['peer_group']) == (mode, scenario, group)
                and trial['strict'] is strict and trial['require_hybrid'] is hybrid,
                'BIND forwarding profile differs')
        for pid in (trial['named_pid'], trial['daemon_pid']):
            require(type(pid) is int and pid > 0 and pid not in pids, 'reused process')
            pids.add(pid)
        require(all(re.fullmatch(r'net:\[[0-9]+\]', trial[k]) for k in ('namespace', 'outer_namespace'))
                and trial['namespace'] != trial['outer_namespace'], 'missing network isolation')
        require(trial['tls_control'] == dict(protocol='TLSv1.3', group=group, verification='0 (ok)',
                alpn='h2' if mode == 'https' else 'dot'), 'TLS peer negotiation differs')
        transport_failure = hybrid and group == 'X25519'
        check_reads(trial, ecs_family, paired, transport_failure)
        connections = 0 if transport_failure else 2 if paired else 1
        require(trial['sources'] == ([] if transport_failure else [SOURCE])
                and trial['listeners'] == ([] if transport_failure else [PEER + '#8854'])
                and type(trial['connections']) is int and trial['connections'] == connections,
                'BIND source, listener or connection reuse differs')
    for first, repeat in zip(trials[::2], trials[1::2], strict=True):
        field = 'reads' if paired else 'cold_queries'
        require(first[field] == repeat[field], 'independent cold peer sequences differ')


def fixture_hashes():
    spec = json.loads((FIXTURES / 'manifest.json').read_bytes())
    return {name: sha256(FIXTURES / name) for name in ('manifest.json', *spec['zones'].values())}


def verify(record, *, require_current=True):
    commit = record['source_commit']
    require(record['case'] == 'S05-PQ-DNSSEC-002' and re.fullmatch(r'[0-9a-f]{40}', commit),
            'BIND forwarding record identity differs')
    subprocess.run(['git', 'merge-base', '--is-ancestor', commit, 'HEAD'], cwd=ROOT, check=True)
    validate_runtime_source(record['runtime_source'], ROOT, commit, require_current=require_current)
    tools_tree = subprocess.check_output(['git', 'rev-parse', f'{commit}:tools/reference'],
                                         cwd=ROOT, text=True).strip()
    require(record['reference_tools_tree'] == tools_tree and record['fixtures'] == fixture_hashes()
            and all(re.fullmatch(r'[0-9a-f]{64}', record[k]) for k in ('daemon_sha256', 'named_sha256'))
            and record['named_version'].startswith('BIND ')
            and any('MLDSA44' in line for line in record['named_build']),
            'BIND build, tools or signed fixture identity differs')
    paired = record.get('paired_views', False)
    require(type(paired) is bool and (not paired or record.get('ecs_family') in CLIENT_ECS),
            'paired views require explicit ECS')
    check_trials(record['trials'], record.get('ecs_family'), paired=paired)


def verify_ecs_matrix(control, families, paired_views, previous, *, require_current=True):
    """Match each shared-daemon view to its independently measured single-view chain."""
    require(control.get('ecs_family') is None and not control.get('paired_views'), 'invalid unscoped control')
    verify(control, require_current=require_current)
    inputs = ('runtime_source', 'fixtures', 'named_sha256', 'daemon_sha256', 'named_version', 'named_build')
    require(all(control[k] == previous[k] for k in inputs), 'BIND controls differ in build or zones')
    for old, new in zip(previous['trials'], control['trials'], strict=True):
        require(all(old[k] == new[k] for k in ('mode', 'scenario', 'strict', 'peer_group', 'require_hybrid',
                                                'cold', 'warm', 'cold_queries', 'warm_queries')),
                'unscoped BIND control differs from the earlier replay')
    for family, single, paired in zip((4, 6), families, paired_views, strict=True):
        for record, shared in ((single, False), (paired, True)):
            require(record.get('ecs_family') == family and record.get('paired_views', False) is shared
                    and all(record[k] == control[k] for k in inputs), 'different BIND matrix inputs')
            verify(record, require_current=require_current)
        profiles = {}
        for bare, row in zip(control['trials'], single['trials'], strict=True):
            for phase in ('cold', 'warm'):
                require(bare[phase] == {k: v for k, v in row[phase].items() if k != 'ecs'}
                        and bare[phase + '_queries'] == [q[:2] for q in row[phase + '_queries']],
                        'BIND ECS changed the validation result or ordered peer work')
            profiles[row['mode'], row['scenario'], row['strict'], row['peer_group'], row['require_hybrid']] = row
        for row in paired['trials']:
            for read in row['reads']:
                isolated = profiles[row['mode'], row['scenario'], read['strict'], row['peer_group'], row['require_hybrid']]
                phase = read['phase']
                require(read['reply'] == isolated[phase] and read['queries'] == isolated[phase + '_queries'],
                        'shared policy view differs from its isolated control')


def build_daemon(root):
    build = subprocess.check_output(['cargo', '+1.99.1', 'build', '--locked', '--offline',
        '-p', 'tdnsd', '--features', 'tdns-resolver/fixture-roots', '--message-format=json'],
        cwd=root, text=True)
    daemon, = [Path(row['executable']) for row in map(json.loads, build.splitlines())
               if row.get('executable') and row['target']['name'] == 'tdnsd']
    return daemon


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--named', required=True, type=Path)
    parser.add_argument('--daemon', type=Path, help=argparse.SUPPRESS)
    parser.add_argument('--child', choices=MODES)
    parser.add_argument('--scenario', choices=SCENARIOS)
    parser.add_argument('--paired-views', action='store_true', help='alternate ordinary and strict views on the same daemon')
    parser.add_argument('--ecs-family', choices=(4, 6), type=int)
    parser.add_argument('--strict', action='store_true')
    parser.add_argument('--classical-peer', action='store_true')
    parser.add_argument('--require-hybrid', action='store_true')
    parser.add_argument('--observe-cache', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.paired_views and not args.ecs_family:
        parser.error('--paired-views needs --ecs-family')
    if args.observe_cache and not (args.child and args.paired_views):
        parser.error('--observe-cache requires a paired-view child')
    named = args.named.resolve()
    if args.child:
        require(args.daemon is not None and args.scenario in SCENARIOS, 'child needs binary and zone')
        daemon = args.daemon.resolve()
        print(json.dumps(trial(named, daemon, args.child, args.scenario, args.strict,
                               'X25519' if args.classical_peer else HYBRID, args.require_hybrid,
                               args.ecs_family, args.paired_views, args.observe_cache)))
        return
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    require(not args.daemon, 'parent capture builds the daemon from its measured source')
    snapshot = capture_runtime_source(ROOT, commit)
    paths = ['tools/reference', str(FIXTURES.relative_to(ROOT))]
    require(not subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=all', '--', *paths],
                                        cwd=ROOT), 'commit capture tools and signed fixtures before measuring')
    daemon = build_daemon(ROOT)
    version = subprocess.check_output([named, '-V'], text=True).splitlines()
    record = dict(case='S05-PQ-DNSSEC-002', source_commit=commit,
                  runtime_source=snapshot,
                  daemon_sha256=sha256(daemon), named_sha256=sha256(named),
                  named_version=version[0], named_build=[s for s in version if s.startswith((
                      'built by ', 'built with ', 'linked to OpenSSL version:', 'DNSSEC algorithms:'))],
                  reference_tools_tree=subprocess.check_output(
                      ['git', 'rev-parse', f'{commit}:tools/reference'], cwd=ROOT, text=True).strip(),
                  fixtures=fixture_hashes(),
                  trials=[])
    if args.ecs_family:
        record['ecs_family'] = args.ecs_family
    profiles = PROFILES
    if args.paired_views:
        record['paired_views'] = True
        profiles = PAIRED_PROFILES
    for mode in MODES:
        for scenario, strict, peer_group, require_hybrid in profiles:
            for _ in range(2):
                cmd = ['unshare', '--user', '--map-root-user', '--net', '--', sys.executable,
                       '-B', __file__, '--named', named, '--daemon', daemon, '--child', mode,
                       '--scenario', scenario]
                if args.paired_views:
                    cmd.append('--paired-views')
                if args.ecs_family:
                    cmd.extend(['--ecs-family', str(args.ecs_family)])
                if strict:
                    cmd.append('--strict')
                if peer_group == 'X25519':
                    cmd.append('--classical-peer')
                if require_hybrid:
                    cmd.append('--require-hybrid')
                raw = subprocess.check_output(cmd, timeout=25, env=dict(
                    os.environ, TDNS_STALE_PARENT_NETNS=os.readlink('/proc/self/ns/net')))
                record['trials'].append(json.loads(raw))
    require(subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip() == commit
            and not subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=all', '--', *paths],
                                            cwd=ROOT)
            and sha256(daemon) == record['daemon_sha256'] and sha256(named) == record['named_sha256'],
            'capture sources or binaries changed during replay')
    verify(record)
    print(json.dumps(record, indent=2))


if __name__ == '__main__':
    main()
