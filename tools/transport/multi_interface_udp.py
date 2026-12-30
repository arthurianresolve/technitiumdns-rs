#!/usr/bin/env python3
"""S03-UDP-DEST-002: two kernel links, repeated link-local addresses, real daemon."""
import argparse
import copy
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import struct
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
SELF = Path(__file__).resolve()
NAME = 'policy.lab.example.com'
NETWORKS = ['192.0.2', '198.51.100']
EVENTS = '''received connection_accepted dispatched replied global_limit peer_limit stream_limit
malformed proxy_rejected receive_failure source_selection_failure send_failure handshake_failure
frame_timeout request_timeout write_timeout cancelled no_reply invalid_reply accept_backoff
task_failure upstream_connect_failure upstream_source_failure upstream_timeout malformed_dns
http_rejected'''.split()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_line(stream):
    # Read directly so a text wrapper cannot hide an already-buffered second
    # readiness line from select. Each line and its entire wait are bounded.
    deadline = time.monotonic() + 5
    value = bytearray()
    while len(value) < 65536:
        remaining = max(0, deadline - time.monotonic())
        require(select.select([stream], [], [], remaining)[0], 'child response deadline')
        byte = os.read(stream.fileno(), 1)
        require(byte, 'child exited before response')
        if byte == b'\n':
            return value.decode('ascii').strip()
        value.extend(byte)
    raise ValueError('child response exceeds line limit')


def line(process):
    return read_line(process.stdout)


def tell(process, command):
    process.stdin.write(json.dumps(command) + '\n')
    process.stdin.flush()
    return json.loads(line(process))


def stop(process):
    if process.poll() is None:
        process.terminate()
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=3)


def question(identifier, name, kind):
    labels = b''.join(bytes([len(part)]) + part.encode('ascii') for part in name.split('.')) + b'\0'
    return struct.pack('!6H', identifier, 0x0100, 1, 0, 0, 0) + labels + struct.pack('!HH', kind, 1)


def read_name(data, position):
    labels, visited, end = [], set(), None
    while len(visited) < 128:
        require(position < len(data), 'truncated DNS owner')
        require(position not in visited, 'cyclic DNS owner')
        visited.add(position)
        length = data[position]
        if length == 0:
            return '.'.join(labels), end or position + 1
        if length & 0xc0 == 0xc0:
            require(position + 1 < len(data), 'truncated DNS pointer')
            target = ((length & 63) << 8) | data[position + 1]
            require(12 <= target < position, 'invalid DNS pointer')
            end = end or position + 2
            position = target
            continue
        require(length <= 63 and position + length < len(data), 'invalid DNS label')
        labels.append(data[position + 1:position + 1 + length].decode('ascii'))
        position += 1 + length
    raise ValueError('DNS owner exceeds traversal limit')


def answer(data, query, expected_kind, expected_value):
    identifier, flags, questions, answers, authorities, additionals = struct.unpack('!6H', data[:12])
    require(identifier == int.from_bytes(query[:2], 'big') and flags & 0x8000 and flags & 15 == 0,
            'wrong DNS reply identity, QR or RCODE')
    require((questions, answers, authorities, additionals) == (1, 1, 0, 0), 'wrong DNS sections')
    require(data[12:len(query)] == query[12:], 'DNS question differs')
    owner, position = read_name(data, len(query))
    expected_owner, _ = read_name(query, 12)
    require(owner == expected_owner, 'wrong answer owner')
    require(position + 10 <= len(data), 'truncated DNS record')
    kind, cls, ttl, length = struct.unpack('!HHIH', data[position:position + 10])
    payload = data[position + 10:]
    require(kind == expected_kind and cls == 1 and len(payload) == length, 'wrong complete DNS record')
    if kind == 16:
        require(payload and payload[0] == len(payload) - 1, 'wrong TXT layout')
        value = payload[1:].decode('ascii')
    else:
        value = str(ipaddress.IPv4Address(payload))
    require(value == expected_value, 'wrong listener group or upstream answer')
    return {'id': identifier, 'kind': kind, 'value': value, 'ttl': ttl, 'flags': flags}


def identity(pid=None):
    pid = pid or os.getpid()
    ticks = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()[19]
    return {'pid': pid, 'start_ticks': int(ticks), 'namespace': os.readlink(f'/proc/{pid}/ns/net')}


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def client(index):
    print(json.dumps(identity()), flush=True)
    active = None
    try:
        for raw in sys.stdin:
            command = json.loads(raw)
            if command['action'] == 'send':
                family = command['family']
                if active:
                    active.close()
                if family == 6:
                    scope = socket.if_nametoindex(f's03c{index}')
                    active = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
                    active.bind(('fe80::1', 0, 0, scope))
                    destination = ('fe80::53', command['port'], 0, scope)
                else:
                    active = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    active.bind((f'{NETWORKS[index]}.2', 0))
                    destination = (f'{NETWORKS[index]}.1', command['port'])
                active.settimeout(3)
                data = question(command['id'], command['name'], command['kind'])
                require(active.sendto(data, destination) == len(data), 'short client send')
                result = {'destination': list(destination), 'query': data.hex()}
            elif command['action'] == 'quiet':
                require(not select.select([active], [], [], 0)[0], 'held reply arrived before release')
                result = {'quiet': True}
            else:
                require(command['action'] == 'receive', 'unknown client operation')
                data, source = active.recvfrom(65536)
                result = {'reply': data.hex(), 'source': list(source)}
            print(json.dumps(result), flush=True)
    finally:
        if active:
            active.close()


def configure(clients):
    def run(*args):
        subprocess.run(args, check=True, stdout=subprocess.DEVNULL)
    run('ip', 'link', 'set', 'lo', 'up')
    identities = []
    for index, process in enumerate(clients):
        hello = json.loads(line(process))
        require(hello['pid'] == process.pid, 'wrong client process')
        require(hello['namespace'] != os.readlink('/proc/self/ns/net'), 'client shares server namespace')
        identities.append(hello)
        server, peer = f's03s{index}', f's03c{index}'
        run('ip', 'link', 'add', server, 'type', 'veth', 'peer', 'name', peer)
        run('ip', 'link', 'set', peer, 'netns', str(process.pid))
        for prefix, interface, host in [([], server, 1),
                                        (['nsenter', '--target', str(process.pid), '--net'], peer, 2)]:
            run(*prefix, 'ip', 'link', 'set', 'lo', 'up')
            run(*prefix, 'ip', 'link', 'set', interface, 'up')
            run(*prefix, 'ip', 'address', 'add', f'{NETWORKS[index]}.{host}/24', 'dev', interface)
            run(*prefix, 'ip', '-6', 'address', 'add', f'fe80::{53 if host == 1 else 1}/64',
                'dev', interface, 'nodad')
        data = subprocess.check_output(['nsenter', '--target', str(process.pid), '--net',
            'ip', '-j', 'link', 'show', 'dev', peer], text=True)
        hello['interface_index'] = json.loads(data)[0]['ifindex']
    require(len({item['namespace'] for item in identities}) == 2, 'clients share a namespace')
    return identities


def snapshot(daemon):
    daemon.send_signal(signal.SIGUSR1)
    require(read_line(daemon.stderr) == 'transport_counters version=1', 'counter header differs')
    counts = {}
    # The daemon writes one bounded snapshot. Text buffering can read ahead,
    # so consume its complete declared field set rather than polling the fd.
    for _ in range(8 * len(EVENTS)):
        fields = read_line(daemon.stderr).split()
        require(len(fields) == 3, 'counter snapshot is incomplete')
        transport, event, count = [field.split('=', 1)[1] for field in fields]
        require((transport, event) not in counts, 'duplicate counter field')
        counts[transport, event] = int(count)
    return {event: count for (transport, event), count in counts.items() if transport == 'Udp'}


def phase(binary, output, clients, family):
    scopes = [socket.if_nametoindex(f's03s{i}') for i in range(2)]
    require(scopes[0] != scopes[1], 'interfaces have the same index')
    config = {
        'cache_directory': str(output / f'feeds{family}'),
        'clients': ['0.0.0.0/0', '::/0'],
        'advanced': {
            'listeners': [{'endpoint': (f'[fe80::53%{scopes[i]}]:0' if family == 6
                                        else f'{NETWORKS[i]}.1:0'), 'group': f'link{i}'} for i in range(2)],
            'groups': [{'name': f'link{i}', 'reporting': True, 'block': [NAME],
                        'response': {'kind': 'nx_domain'}} for i in range(2)],
        },
    }
    config_path = output / f'policy{family}.json'
    config_path.write_text(json.dumps(config))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream:
        upstream.bind(('127.0.0.1', 0))
        upstream.settimeout(3)
        daemon = subprocess.Popen([str(binary), '--admin-listen', '127.0.0.1:0', '--dns-listen',
            '[::]:0' if family == 6 else '0.0.0.0:0', '--blocking-config', str(config_path),
            '--upstream-udp', f'127.0.0.1:{upstream.getsockname()[1]}'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
        try:
            while True:
                ready = line(daemon)
                if ready.startswith('DNS listening on '):
                    port = int(ready.rsplit(':', 1)[1])
                    break
            daemon_identity = identity(daemon.pid)
            daemon_identity['binary_sha256'] = digest(f'/proc/{daemon.pid}/exe')
            initial = snapshot(daemon)
            require(all(n == 0 for n in initial.values()), 'nonzero initial UDP counters')
            rows = []
            for held in range(2):
                fast = 1 - held
                identifier = family * 100 + held * 10
                sent = tell(clients[held], {'action': 'send', 'family': family, 'port': port,
                    'id': identifier, 'name': f'held{family}-{held}.lab.example.com', 'kind': 1})
                request, peer = upstream.recvfrom(4096)
                # Resolver IDs are independent; check the exact question and complete frame.
                expected = bytes.fromhex(sent['query'])
                require(request[12:len(expected)] == expected[12:] and len(request) >= len(expected), 'wrong held upstream question')
                immediate = tell(clients[fast], {'action': 'send', 'family': family, 'port': port,
                    'id': identifier + 1, 'name': NAME, 'kind': 16})
                response = tell(clients[fast], {'action': 'receive'})
                require(response['source'] == immediate['destination'], 'fast reply source/interface differs')
                decoded = answer(bytes.fromhex(response['reply']), bytes.fromhex(immediate['query']), 16,
                    f'source=advanced-blocking-app; group=link{fast}; domain={NAME}')
                require(tell(clients[held], {'action': 'quiet'}) == {'quiet': True}, 'missing hold control')
                address = f'192.0.2.{50 + held}'
                reply = struct.pack('!6H', int.from_bytes(request[:2], 'big'), 0x8180, 1, 1, 0, 0)
                reply += expected[12:] + b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 30, 4) + socket.inet_aton(address)
                upstream.sendto(reply, peer)
                late = tell(clients[held], {'action': 'receive'})
                require(late['source'] == sent['destination'], 'delayed reply source/interface differs')
                delayed = answer(bytes.fromhex(late['reply']), expected, 1, address)
                rows.append({'held_link': held, 'fast_link': fast, 'fast': decoded, 'delayed': delayed,
                             'held_quiet_before_release': True, 'reply_order': [fast, held],
                             'fast_source': response['source'], 'delayed_source': late['source'],
                             'wire': {'fast_query': immediate['query'], 'fast_reply': response['reply'],
                                      'held_query': sent['query'], 'held_reply': late['reply'],
                                      'upstream_query': request.hex(), 'upstream_reply': reply.hex()}})
            counts = snapshot(daemon)
            for event, expected in [('received', 4), ('dispatched', 4), ('replied', 4),
                                     ('source_selection_failure', 0), ('send_failure', 0),
                                     ('malformed', 0), ('no_reply', 0)]:
                require(counts[event] == expected, f'wrong UDP counter: {event}')
            daemon.terminate()
            require(daemon.wait(timeout=3) == 0, 'daemon shutdown failed')
            for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
                with socket.socket(socket.AF_INET6 if family == 6 else socket.AF_INET, kind) as rebound:
                    rebound.bind(('::' if family == 6 else '0.0.0.0', port))
            return {'family': family, 'port': port, 'daemon': daemon_identity, 'server_interface_indices': scopes, 'rows': rows,
                    'initial_udp_counters': initial, 'udp_counters': counts, 'shutdown_and_rebind': True}
        finally:
            stop(daemon)
            (output / f'daemon{family}-stderr.log').write_text(daemon.stderr.read())


def namespace(binary, output, outer):
    current = os.readlink('/proc/self/ns/net')
    require(current != outer, 'private server namespace required')
    clients = []
    try:
        for index in range(2):
            clients.append(subprocess.Popen(['unshare', '--net', '--', sys.executable, str(SELF),
                'client', str(index)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=(output / f'client{index}-stderr.log').open('w'), text=True, bufsize=1))
        peers = configure(clients)
        report = {'case': 'S03-UDP-DEST-002', 'server': identity(), 'clients': peers,
                  'phases': [phase(binary, output, clients, family) for family in (4, 6)]}
        (output / 'observation.json').write_text(json.dumps(report, indent=2) + '\n')
    finally:
        for process in clients:
            stop(process)


def validate(report):
    require(report['case'] == 'S03-UDP-DEST-002', 'wrong case')
    clients = report['clients']
    require(len(clients) == 2, 'wrong client count')
    identities = [report['server'], *clients]
    require(all(type(p['pid']) is int and p['pid'] > 0 and type(p['start_ticks']) is int and p['start_ticks'] > 0
                for p in identities), 'invalid process identity')
    require(all(type(p['interface_index']) is int and p['interface_index'] > 0 for p in clients), 'invalid client interface')
    require(len({p['namespace'] for p in identities}) == 3, 'namespaces not isolated')
    require(len({(p['pid'], p['start_ticks']) for p in identities}) == 3, 'process identities reused')
    require([p['family'] for p in report['phases']] == [4, 6], 'missing address family')
    for phase in report['phases']:
        family, port = phase['family'], phase['port']
        require(phase['daemon']['namespace'] == report['server']['namespace'], 'daemon left server namespace')
        require(type(port) is int and 0 < port < 65536, 'wrong listener port')
        scopes = phase['server_interface_indices']
        require(len(scopes) == 2 and len(set(scopes)) == 2 and all(type(n) is int and n > 0 for n in scopes),
                'server interface identities differ')
        require(phase['initial_udp_counters'] == dict.fromkeys(EVENTS, 0), 'initial counters differ')
        expected_counts = dict.fromkeys(EVENTS, 0)
        expected_counts.update(received=4, dispatched=4, replied=4)
        require(phase['udp_counters'] == expected_counts, 'final counters differ')
        require(phase['shutdown_and_rebind'] is True, 'missing shutdown/rebind control')
        require(len(phase['rows']) == 2, 'missing reverse-order schedule')
        for held, row in enumerate(phase['rows']):
            fast = 1 - held
            require((row['held_link'], row['fast_link']) == (held, fast)
                    and row['reply_order'] == [fast, held]
                    and row['held_quiet_before_release'] is True, 'wrong completion order or hold witness')
            for label, index in [('fast', fast), ('delayed', held)]:
                expected_source = ([f'{NETWORKS[index]}.1', port] if family == 4 else
                                   ['fe80::53', port, 0, clients[index]['interface_index']])
                require(row[label + '_source'] == expected_source, 'wrong scoped source endpoint')
                dns = row[label]
                require(dns['id'] == family * 100 + held * 10 + (1 if label == 'fast' else 0), 'wrong DNS ID')
                require(dns['flags'] & 0x8000 and dns['flags'] & 0x780f == 0, 'wrong DNS QR/opcode/RCODE')
                require(type(dns['ttl']) is int and 0 <= dns['ttl'] <= 2**32 - 1, 'invalid TTL representation')
            require(row['fast']['kind'] == 16 and row['fast']['value'] ==
                    f'source=advanced-blocking-app; group=link{fast}; domain={NAME}', 'wrong listener policy group')
            require(row['delayed']['kind'] == 1 and row['delayed']['value'] == f'192.0.2.{50 + held}'
                    and 0 < row['delayed']['ttl'] <= 30, 'wrong controlled upstream answer')
            if 'wire' in row:
                wire = {key: bytes.fromhex(value) for key, value in row['wire'].items()}
                require(answer(wire['fast_reply'], wire['fast_query'], 16, row['fast']['value']) == row['fast'],
                        'raw policy response differs from summary')
                require(answer(wire['held_reply'], wire['held_query'], 1, row['delayed']['value']) == row['delayed'],
                        'raw delayed response differs from summary')


def controls(report):
    mutations = {
        'reply interface dropped': lambda r: r['phases'][1]['rows'][0]['fast_source'].__setitem__(3, 0),
        'listener group swapped': lambda r: r['phases'][0]['rows'][0]['fast'].__setitem__('value', f'source=advanced-blocking-app; group=link0; domain={NAME}'),
        'hold witness absent': lambda r: r['phases'][0]['rows'][0].__setitem__('held_quiet_before_release', False),
        'completion order changed': lambda r: r['phases'][1]['rows'][1].__setitem__('reply_order', [1, 0]),
        'replied counter lost': lambda r: r['phases'][0]['udp_counters'].__setitem__('replied', 3),
        'initial counters reused': lambda r: r['phases'][1]['initial_udp_counters'].__setitem__('received', 1),
        'client namespace shared': lambda r: r['clients'][1].__setitem__('namespace', r['clients'][0]['namespace']),
    }
    for label, mutate in mutations.items():
        changed = copy.deepcopy(report)
        mutate(changed)
        try:
            validate(changed)
        except ValueError:
            continue
        raise ValueError(f'negative control accepted: {label}')
    return list(mutations)


def git(*arguments):
    return subprocess.check_output(['git', *arguments], cwd=ROOT, text=True).strip()


def check_ordinary_build(artifacts):
    # A shared Cargo target can carry an observer overlay from a different worktree.
    # Registry dependencies can be warm, but every local crate must be rebuilt.
    manifests = set()
    for item in artifacts:
        if item.get('reason') != 'compiler-artifact':
            continue
        manifest = Path(item['manifest_path']).resolve()
        if manifest.is_relative_to(ROOT):
            require(item['fresh'] is False,
                    f'reused project artifact {manifest.relative_to(ROOT)}, use a fresh CARGO_TARGET_DIR')
            manifests.add(manifest.relative_to(ROOT).as_posix())
    require({'crates/tdnsd/Cargo.toml', 'crates/tdns-policy/Cargo.toml',
             'crates/tdns-resolver/Cargo.toml'} <= manifests, 'ordinary daemon build incomplete')


def capture(output):
    paths = ['crates', 'vendor', 'Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml', '.cargo', str(SELF.relative_to(ROOT))]
    require(not git('status', '--porcelain', '--untracked-files=all', '--', *paths), 'capture runtime/tool source is dirty')
    require(not git('ls-files', '--others', '--ignored', '--exclude-standard', '--', '.cargo'), 'ignored Cargo overrides present')
    require(not any(os.environ.get(key) for key in ('RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS',
            'RUSTC_WRAPPER', 'RUSTC_WORKSPACE_WRAPPER', 'CARGO_BUILD_RUSTFLAGS')), 'unrecorded compiler override present')
    output.mkdir()
    source = git('rev-parse', 'HEAD')
    environment = os.environ.copy()
    environment.setdefault('CARGO_TARGET_DIR', str(output.resolve() / 'target'))
    build = subprocess.run(['cargo', '+1.99.1', 'build', '-p', 'tdnsd', '--locked', '--offline', '--message-format=json'],
                           cwd=ROOT, env=environment, capture_output=True, text=True, check=True)
    (output / 'build.jsonl').write_text(build.stdout)
    (output / 'build.log').write_text(build.stderr)
    artifacts = [json.loads(row) for row in build.stdout.splitlines()]
    check_ordinary_build(artifacts)
    executables = [item['executable'] for item in artifacts if item.get('reason') == 'compiler-artifact'
                   and item.get('target', {}).get('name') == 'tdnsd' and item.get('executable')]
    require(len(executables) == 1, 'missing daemon build artifact')
    artifact = next(item for item in artifacts if item.get('executable') == executables[0])
    require(artifact['features'] == [], 'unexpected daemon feature selection')
    binary = Path(executables[0]).resolve()
    binary_sha = digest(binary)
    outer = os.readlink('/proc/self/ns/net')
    repetitions = []
    for label in ('a', 'b'):
        trial = output / label
        trial.mkdir()
        with (trial / 'controller.log').open('w') as log:
            subprocess.run(['unshare', '--user', '--map-root-user', '--net', '--', sys.executable,
                str(SELF), 'namespace', str(binary), str(trial), outer], check=True,
                stdout=log, stderr=subprocess.STDOUT, timeout=60)
        report = json.loads((trial / 'observation.json').read_text())
        validate(report)
        for phase in report['phases']:
            require(phase['daemon']['binary_sha256'] == binary_sha, 'executed daemon binary differs')
        report['raw_sha256'] = digest(trial / 'observation.json')
        for phase in report['phases']:
            for row in phase['rows']:
                del row['wire']
        repetitions.append(report)
    require(digest(binary) == binary_sha and git('rev-parse', 'HEAD') == source
            and not git('status', '--porcelain', '--untracked-files=all', '--', *paths), 'capture inputs changed')
    all_identities = [r['server'] for r in repetitions] + [p for r in repetitions for p in r['clients']]
    all_identities += [p['daemon'] for r in repetitions for p in r['phases']]
    require(len({(p['pid'], p['start_ticks']) for p in all_identities}) == 10, 'process reused across captures')
    result = {'schema': 'technitiumdns-rs.s03-multi-interface-udp.v1', 'source_commit': source,
              'crate_tree': git('rev-parse', 'HEAD:crates'), 'binary_sha256': binary_sha,
              'vendor_tree': git('rev-parse', 'HEAD:vendor'),
              'tool_sha256': digest(SELF), 'lock_sha256': digest(ROOT / 'Cargo.lock'),
              'compiler': subprocess.check_output(['rustc', '+1.99.1', '-vV'], text=True).splitlines(),
              'build': {'profile': 'dev', 'features': artifact['features'], 'artifact_profile': artifact['profile'],
                        'locked': True, 'offline': True,
                        'environment': {key: os.environ.get(key) for key in
                            ('CARGO_INCREMENTAL', 'CARGO_PROFILE_DEV_DEBUG', 'CARGO_BUILD_TARGET')}},
              'repetitions': repetitions, 'controls_rejected': controls(repetitions[0]),
              'review_status': 'pending independent review; functional candidate observations only'}
    validate_record(result)
    (output / 'report.json').write_text(json.dumps(result, indent=2) + '\n')
    print('S03-UDP-DEST-002: 16 replies, four daemon processes, two client links; seven controls rejected')


def validate_record(record):
    require(record['schema'] == 'technitiumdns-rs.s03-multi-interface-udp.v1', 'wrong report schema')
    source = record['source_commit']
    require(re.fullmatch('[a-f0-9]{40}', source), 'invalid source commit')
    require(record['crate_tree'] == git('rev-parse', source + ':crates')
            and record['vendor_tree'] == git('rev-parse', source + ':vendor'), 'runtime trees differ')
    for path, key in [(str(SELF.relative_to(ROOT)), 'tool_sha256'), ('Cargo.lock', 'lock_sha256')]:
        original = subprocess.check_output(['git', 'show', source + ':' + path], cwd=ROOT)
        require(hashlib.sha256(original).hexdigest() == record[key], 'pinned source input differs')
    require(re.fullmatch('[a-f0-9]{64}', record['binary_sha256']), 'invalid binary digest')
    require('release: 1.99.1' in record['compiler'] and record['build']['features'] == []
            and record['build']['profile'] == 'dev' and record['build']['locked'] is True
            and record['build']['offline'] is True, 'build provenance differs')
    require(record['review_status'] == 'pending independent review; functional candidate observations only',
            'unsupported review claim')
    require(len(record['repetitions']) == 2, 'missing independent repetition')
    identities = []
    for report in record['repetitions']:
        validate(report)
        require(re.fullmatch('[a-f0-9]{64}', report['raw_sha256']), 'missing raw observation digest')
        identities.extend([report['server'], *report['clients']])
        for phase in report['phases']:
            require(phase['daemon']['binary_sha256'] == record['binary_sha256'], 'observed binary differs')
            identities.append(phase['daemon'])
    require(len({(p['pid'], p['start_ticks']) for p in identities}) == 10, 'process identity reused')
    require(record['controls_rejected'] == controls(record['repetitions'][0]), 'control inventory differs')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['client', 'namespace', 'capture', 'verify'])
    parser.add_argument('arguments', nargs='+')
    args = parser.parse_args()
    if args.mode == 'client':
        client(int(args.arguments[0]))
    elif args.mode == 'capture':
        capture(Path(args.arguments[0]).resolve())
    elif args.mode == 'verify':
        validate_record(json.loads(Path(args.arguments[0]).read_text()))
        print('S03-UDP-DEST-002 submitted records verified for their pinned source; independent review remains open')
    else:
        binary, output, outer = args.arguments
        namespace(Path(binary).resolve(), Path(output).resolve(), outer)


if __name__ == '__main__':
    main()
