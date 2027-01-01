"""Q046, Q048 and Q049, with one stock daemon and isolated loopback peers."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
from queue import Empty, Queue
import signal
import socket
import struct
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
import time

import dns.flags
import dns.message
import dns.rcode
import dns.rrset

from compare_policy_lists import require
from handoff_cases import sha
from replay_resolver_service import channel, quiet, target


ORIGIN = 'lab.example.com.'
HOST = 'www.' + ORIGIN
SHARED = 'shared.lifecycle.example.com.'
LOCAL = '127.0.0.1'
WAIT = 5


def encode(value):
    return json.dumps(value, separators=(',', ':'), sort_keys=True).encode()


def zone(serial, last, origin=ORIGIN):
    return dict(origin=origin, primary='ns.' + origin, serial=serial, records=[
        dict(name=name + '.' + origin, type='A', value=f'192.0.2.{last}', ttl=60)
        for name in ('www', 'pending')])


def manifest(generation, reverse=False):
    offset = 10 * (generation - 1)
    views = [
        dict(name='broad', clients=['127.0.0.0/24', '::/0'], zones=[zone(generation, offset + 2)]),
        dict(name='narrow', clients=['127.0.0.2/32', '::1/128'], zones=[zone(generation, offset + 3)]),
        dict(name='denied', clients=['127.0.0.3/32'], zones=[]),
        dict(name='permitted', clients=['127.0.0.4/32'],
             zones=[zone(generation, offset + 4)] if generation > 1 else []),
    ]
    return encode(dict(generation=generation, zones=[zone(generation, offset + 1)],
                       views=views[::-1] if reverse else views))


def fields(line):
    tokens = line.split()[1:]
    result = dict(item.split('=', 1) for item in tokens)
    require(len(tokens) == len(result), 'duplicate counter field')
    return result


def check_quic_sockets(line, phase):
    """These handoff fixtures open no project-owned QUIC sockets."""
    require(line.startswith('project_quic_socket_ownership '), 'QUIC socket sample missing')
    require(fields(line) == dict(version='1', phase=phase, sampling='atomic_best_effort',
                                 listener_doq_udp_sockets='0', listener_doh3_udp_sockets='0',
                                 managed_doq_udp_sockets='0', native_quic_udp_sockets='unavailable',
                                 outbound_doh3_udp_sockets='unavailable'), 'invalid QUIC socket sample')


def check_native_sockets(line):
    """Consume the native owner sample without treating it as a pool reservation."""
    require(line.startswith('native_socket_ownership '), 'native socket sample missing')
    sample = fields(line)
    counts = [sample.pop(key, '') for key in ('udp_sockets', 'tcp_streams', 'tcp_connecting')]
    require(all(value.isascii() and value.isdecimal() for value in counts), 'invalid native socket counts')
    require(sample == dict(version='1', sampling='best_effort', scope='native_non_pool_udp_tcp',
                           quiescent=str(not any(map(int, counts))).lower(), other_transports='unavailable'),
            'invalid native socket sample')


def check_hickory_cache(line, phase):
    """Check the current cache frame for both forwarded and iterative handoff routes."""
    require(line.startswith('hickory_cache_ownership '), 'Hickory cache sample missing')
    sample = fields(line)
    require(sample.pop('version', None) == '2' and sample.pop('sampling', None) == 'best_effort',
            'unexpected Hickory cache schema')
    shared = (
        ('response_cache_entries', 'response_cache_capacity'),
        ('validation_cache_entries', 'validation_cache_capacity'),
        ('mtl_ladder_cache_entries', 'mtl_ladder_cache_entry_capacity'),
        ('mtl_ladder_cache_bytes', 'mtl_ladder_cache_byte_capacity'),
    )
    iterative = (
        ('validated_response_cache_entries', 'validated_response_cache_capacity'),
        ('name_server_cache_entries', 'name_server_cache_capacity'),
        ('connection_cache_entries', 'connection_cache_capacity'),
    )
    any_owner = False
    for prefix, owner, pairs in (('', 'recursor_instances', shared + iterative),
                                  ('ordinary_', 'ordinary_resolver_instances', shared)):
        count = sample.pop(owner, '')
        require(count.isascii() and count.isdecimal(), 'missing Hickory owner count')
        any_owner |= int(count) > 0
        for entries, limit in pairs:
            value = sample.pop(prefix + entries, '')
            capacity = sample.pop(prefix + limit, '')
            require(capacity.isascii() and capacity.isdecimal(), 'missing Hickory cache capacity')
            if int(count) == 0:
                require(value == capacity == '0', 'Hickory cache without an owner')
            elif value != 'unavailable':
                require(value.isascii() and value.isdecimal() and int(value) <= int(capacity),
                        'invalid Hickory cache occupancy')
    require(not sample and any_owner == (phase == 'running'), 'unexpected Hickory cache ownership')


def read_lines(pipe, events):
    for line in pipe:
        events.put(line.strip())
    events.put(None)


class Daemon:
    def __init__(self, process, binary, root, report, ipv6):
        self.process, self.binary, self.root, self.report = process, binary, root, report
        start = Path(f'/proc/{process.pid}/stat').read_text().rsplit(')', 1)[1].split()[19]
        self.identity = sha(f'{process.pid}:{start}'.encode())
        self.state = root / 'state'
        self.active = self.state / 'authority.json'
        self.socket = self.state / 'authority-control.sock'
        self.events = Queue()
        ready = Queue()
        for pipe, queue in ((process.stderr, self.events), (process.stdout, ready)):
            Thread(target=read_lines, args=(pipe, queue), daemon=True).start()
        require((ready.get(timeout=WAIT) or '').startswith('admin listening on '), 'admin startup failed')
        line = ready.get(timeout=WAIT) or ''
        ip = '::1' if ipv6 else LOCAL
        require(line.startswith('DNS listening on ' + ('[::1]:' if ipv6 else LOCAL + ':')),
                f'unexpected DNS listener {line}')
        self.addr = (ip, int(line.rsplit(':', 1)[1]))
        require(os.path.samefile(f'/proc/{process.pid}/exe', binary), 'daemon executable changed')

    def next_line(self):
        try:
            line = self.events.get(timeout=WAIT)
        except Empty as error:
            raise ValueError('daemon event deadline') from error
        require(line is not None, 'daemon ended before the expected event')
        return line

    def resources(self, phase):
        ownership = self.next_line()
        require(ownership.startswith('dnscrypt_state_ownership '), 'DNSCrypt ownership sample missing')
        dnscrypt = fields(ownership)
        check_quic_sockets(self.next_line(), phase)
        header = self.next_line()
        require(header.startswith(f'resource_budget version=3 phase={phase} '), header)
        require(self.next_line().startswith('client_admission version=1 '), 'client sample missing')
        for resource in ('connection', 'stream', 'resolver_waiter'):
            require(self.next_line().startswith(f'resource={resource} '), 'wrong client resource')
        line = self.next_line()
        require(line.startswith('native_resource_budget version=7 '), line)
        # Consume the entire frame before accepting a reload acknowledgement.
        check_hickory_cache(self.next_line(), phase)
        check_native_sockets(self.next_line())
        require(self.next_line() == 'forwarder_resource_budget unavailable=true', 'unexpected forwarder')
        require(self.next_line().startswith('resource_unmeasured version=4 '), 'incomplete report')
        require(self.next_line().startswith('process_descriptors version=1 '), 'process descriptor sample missing')
        data = fields(line)
        keys = ('workers_in_use', 'flights', 'waiters_in_use', 'cache_entries',
                'cache_reserved_bytes', 'cache_expiry_reclaims', 'cache_fifo_evictions',
                'failure_entries', 'failure_expiry_records', 'worker_acquisition_waiters', 'cache_byte_limit',
                'failure_byte_limit', 'failure_reserved_bytes', 'failure_fifo_evictions')
        return {key: int(data[key]) if data[key] != 'unavailable' else None for key in keys} | {
            'version': int(data['version']), 'quiescent': data['quiescent'],
            'dnscrypt_state_ownership': dnscrypt}

    def snapshot(self):
        self.process.send_signal(signal.SIGUSR1)
        require(self.next_line() == 'transport_counters version=1', 'missing transport header')
        result = {}
        for _ in range(512):
            line = self.next_line()
            if line == 'resolver_counters version=1 mode=native':
                break
            require(line.startswith('transport='), line)
            if line.startswith('transport=Tcp event=request_timeout '):
                result['tcp_timeout'] = int(line.split('count=')[1])
        else:
            raise ValueError('no resolver header')
        for _ in range(16):
            event, count = self.next_line().split()
            result[event.removeprefix('event=')] = int(count.removeprefix('count='))
        if self.report:
            result['budget'] = self.resources('running')
        return result

    def until(self, **expected):
        deadline = time.monotonic() + 2
        while True:
            sample = self.snapshot()
            if all(sample[k] == v for k, v in expected.items()):
                return sample
            require(time.monotonic() < deadline, f'expected {expected}, sampled {sample}')
            time.sleep(.015)

    def publish(self, data, generation):
        (self.root / 'candidate.json').write_bytes(data)
        self.process.send_signal(signal.SIGHUP)
        line = self.next_line()
        require(line == f'tdnsd: authority published {generation}', line)
        require(self.active.read_bytes() == data, 'wrong durable generation')

    def stop(self):
        self.process.terminate()
        self.process.wait(timeout=WAIT)
        require(self.process.returncode == 0, 'daemon shutdown failed')
        shutdown = self.resources('shutdown') if self.report else None
        require(self.events.get(timeout=WAIT) is None, 'unexpected extra daemon output')
        return shutdown


@contextmanager
def running(binary, views, *, root=None, data=None, report=False, ipv6=False, limits=None,
            request_ms=3000, control=False, environment=None):
    with TemporaryDirectory() as work:
        root = root or Path(work)
        path = root / 'resolver.json'
        path.write_bytes(encode(dict(views=views, limits=limits or {})))
        cmd = [binary, '--admin-listen', LOCAL + ':0', '--dns-listen', '[::1]:0' if ipv6 else LOCAL + ':0',
               '--resolver-config', path, '--dns-request-timeout-ms', str(request_ms)]
        if data is not None or control:
            state = root / 'state'
            state.mkdir(mode=0o700, exist_ok=True)
            cmd.extend(['--authority-state', state])
        if data is not None:
            candidate = root / 'candidate.json'
            candidate.write_bytes(data)
            cmd.extend(['--authority-config', candidate])
        if control:
            cmd.append('--authority-control')
        if report:
            cmd.append('--resource-report')
        with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                              env=environment) as proc:
            try:
                daemon = Daemon(proc, binary, root, report, ipv6)
                yield daemon
                if proc.poll() is None:
                    daemon.stop()
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()


def request(name, ident, rd=True, kind='A', *, do=False):
    return dns.message.make_query(name, kind, id=ident, flags=dns.flags.RD if rd else 0,
                                  use_edns=0, payload=1232, want_dnssec=do)


def send(client, msg, tcp=False):
    wire = msg.to_wire()
    client.sendall((struct.pack('!H', len(wire)) if tcp else b'') + wire)


def read_exact(stream, length):
    data = bytearray()
    while len(data) < length:
        part = stream.recv(length - len(data))
        require(part, 'incomplete stream frame')
        data.extend(part)
    return bytes(data)


def reply(client, msg, expected, aa, ra=True):
    result = dns.message.from_wire(client.recv(65535))
    flags = dns.flags.QR | msg.flags | (dns.flags.AA if aa else 0) | (dns.flags.RA if ra else 0)
    if expected is None:
        flags |= dns.rcode.REFUSED
    require(result.id == msg.id and result.question == msg.question and result.flags == flags
            and not result.authority and not result.additional, f'wrong reply {result}')
    if expected is None:
        require(not result.answer, 'refusal carried an answer')
        return None
    rrset, = result.answer
    item, = rrset
    question, = msg.question
    require((rrset.name, rrset.rdclass, rrset.rdtype) == (question.name, 1, question.rdtype),
            'answer owner/class/type differs')
    value = item.serial if question.rdtype == dns.rdatatype.SOA else item.address
    require(value == expected, f'{msg.id} expected {expected}, got {value}')
    if aa:
        require(rrset.ttl == (300 if question.rdtype == dns.rdatatype.SOA else 60), 'authority TTL')
    return [value, rrset.ttl]


def hold(peer, name):
    packet, source = peer.recvfrom(65535)
    msg = dns.message.from_wire(packet)
    require(msg.question == request(name, 0).question and msg.flags == dns.flags.RD
            and source[0] == LOCAL, 'unexpected peer request')
    return msg, source


def release(peer, held, address, ttl=60):
    msg, source = held
    response = dns.message.make_response(msg, recursion_available=True)
    response.answer.append(dns.rrset.from_text(msg.question[0].name, ttl, 'IN', 'A', address))
    peer.sendto(response.to_wire(), source)


def lifecycle(binary, report):
    def lookup(ident):
        # Re-read the exact key. DO-clear can reuse a DO-capable sibling.
        return request(SHARED, ident, do=True)

    limits = dict(workers=1, queue=0, waiters=2, entries=1, cache_bytes=8192,
                  client_ms=1200, worker_ms=5000)
    samples = {}
    answers = []
    with channel() as peer, channel() as survivor, channel() as replacement:
        views = [dict(clients=LOCAL + '/32', default=target(peer))]
        with running(binary, views, data=manifest(1), report=report, limits=limits) as server:
            survivor.connect(server.addr)
            replacement.connect(server.addr)
            samples['idle'] = server.snapshot()
            with socket.create_connection(server.addr, timeout=WAIT) as tcp:
                send(tcp, lookup(49001), tcp=True)
                held = hold(peer, SHARED)
                # The resolver cancels this wait at its own deadline, before ingress expires.
                time.sleep(.6)
                second = lookup(49002)
                send(survivor, second)
                samples['shared'] = server.until(shared_lookups=1)
                server.publish(manifest(2), 2)
                local = request(HOST, 49003)
                send(replacement, local)
                answers.append(reply(replacement, local, '192.0.2.12', True))
                size, = struct.unpack('!H', read_exact(tcp, 2))
                error = dns.message.from_wire(read_exact(tcp, size))
                require(error.id == 49001 and error.question == second.question and
                        error.rcode() == dns.rcode.SERVFAIL and not error.answer, str(error))
                answers.append([error.id, error.rcode(), [int(o.code) for o in error.options]])
            samples['cancel'] = server.snapshot()
            third = lookup(49004)
            send(replacement, third)
            samples['rejoin'] = server.until(shared_lookups=2)
            release(peer, held, '192.0.2.81', 1)
            for client, msg in ((survivor, second), (replacement, third)):
                answers.append(reply(client, msg, '192.0.2.81', False))
            for ident, address in ((49005, '192.0.2.81'), (49007, '192.0.2.82')):
                warm = lookup(ident)
                send(survivor, warm)
                answers.append(reply(survivor, warm, address, False))
                quiet(peer)
                if ident == 49005:
                    samples['cached'] = server.snapshot()
                    time.sleep(1.1)
                    fresh = lookup(49006)
                    send(survivor, fresh)
                    held = hold(peer, SHARED)
                    samples['retired'] = server.snapshot()
                    release(peer, held, '192.0.2.82')
                    answers.append(reply(survivor, fresh, '192.0.2.82', False))
            samples['replaced'] = server.snapshot()
            shutdown = server.stop()
            quiet(peer)
    return dict(process=server.identity, report=report, answers=answers, samples=samples, shutdown=shutdown)


def operator(server, data, base, removal=(), *, approve=False, reviewed=None, reject=None):
    candidate = server.root / 'review.json'
    candidate.write_bytes(data)
    command = [server.binary, 'authority', 'approve' if approve else 'preview',
               '--online', '--state', server.state, '--manifest', candidate]
    digest = sha(reviewed if reviewed is not None else data)
    if approve:
        command.extend(['--sha256', digest, '--base-generation', str(base), *removal])
    result = subprocess.run(command, capture_output=True, timeout=10, text=True)
    if reject:
        require(result.returncode != 0 and reject in result.stderr, result.stderr or result.stdout)
    else:
        require(result.returncode == 0 and digest in result.stdout, result.stderr or result.stdout)
        if not approve:
            require(f'generation: {base} -> {json.loads(data)["generation"]}' in result.stdout,
                    'preview base or generation differs')
    return result.stdout


def probe(server, ip, ident, expected, *, name=HOST, kind='A', rd=True, ra=True):
    family = socket.AF_INET6 if ':' in ip else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as client:
        client.settimeout(WAIT)
        client.bind((ip, 0))
        client.connect(server.addr)
        msg = request(name, ident, rd, kind)
        send(client, msg)
        return reply(client, msg, expected, expected is not None, ra)


def check_views(server, generation):
    result = {}
    for i, (ip, suffix, allowed) in enumerate((
        ('127.0.1.1', 1, False), (LOCAL, 2, True), ('127.0.0.2', 3, True),
        ('127.0.0.4', 4, True),
    )):
        if suffix == 4 and generation == 1:
            continue
        address = f'192.0.2.{10 * (generation - 1) + suffix}'
        result[ip] = [probe(server, ip, 48001+i, address, ra=allowed, rd=False),
                      probe(server, ip, 48010+i, generation, name=ORIGIN, kind='SOA', ra=allowed)]
    for rd in (False, True):
        probe(server, '127.0.0.3', 48020 + rd, None, rd=rd, ra=False)
    return result


def view_trial(binary, reverse):
    with TemporaryDirectory() as work, channel() as peer, channel('127.0.0.4') as client:
        views = [dict(clients=ip, default=target(peer))
                 for ip in ('127.0.0.1/32', '127.0.0.2/32', '127.0.0.4/32', '::1/128')]
        old, new = (manifest(g, reverse) for g in (1, 2))
        options = dict(root=Path(work), control=True)
        with running(binary, views, data=old, **options) as server:
            processes = [server.identity]
            before = check_views(server, 1)
            probe(server, '127.0.0.4', 48023, None, rd=False)
            quiet(peer)
            client.connect(server.addr)
            recursive = []
            for ident in (48024, 48025):
                msg = request(HOST, ident)
                send(client, msg)
                if ident == 48024:
                    release(peer, hold(peer, HOST), '192.0.2.99')
                recursive.append(reply(client, msg, '192.0.2.99', False))
                quiet(peer)
            pending = request('pending.' + ORIGIN, 48026)
            send(client, pending)
            held = hold(peer, 'pending.' + ORIGIN)
            operator(server, new, 1)
            operator(server, new, 1, approve=True)
            after = check_views(server, 2)
            release(peer, held, '192.0.2.99')
            recursive.append(reply(client, pending, '192.0.2.99', False))
            published = probe(server, '127.0.0.4', 48027, '192.0.2.14', name='pending.' + ORIGIN)
            counters = server.snapshot()
            require(server.active.read_bytes() == new, 'view persistence differs')
            quiet(peer)
        with running(binary, views, **options) as server:
            processes.append(server.identity)
            recovered = check_views(server, 2)
            require(after == recovered and server.active.read_bytes() == new, 'view restart differs')
        with running(binary, views, ipv6=True, **options) as server:
            processes.append(server.identity)
            v6 = probe(server, '::1', 48028, '192.0.2.13')
        quiet(peer)
    return dict(reverse=reverse, before=before, after=after, recovered=recovered, ipv6=v6,
                processes=processes, recursive=recursive, published=published, counters=counters,
                generations=[sha(old), sha(new)])


def frame(data, base=None):
    header = encode(dict(operation='preview' if base is None else 'approve',
                         expected_digest=None if base is None else sha(data),
                         expected_base_generation=base, confirmed_removals=[], confirmed_view_removals=[]))
    return b''.join(struct.pack('!I', len(part)) + part for part in (header, data))


def connect(server):
    stream = socket.socket(socket.AF_UNIX)
    stream.settimeout(WAIT)
    stream.connect(str(server.socket))
    return stream


def response(stream):
    size, = struct.unpack('!I', read_exact(stream, 4))
    require(0 < size <= 16 * 1024 * 1024, 'invalid control frame length')
    return json.loads(read_exact(stream, size))


def approvals(binary):
    original = manifest(1)
    second = manifest(2)
    third = manifest(3)
    with TemporaryDirectory() as work, channel() as peer:
        views = [dict(clients='127.0.0.0/8', default=target(peer))]
        options = dict(root=Path(work), control=True)
        with running(binary, views, data=original, **options) as server:
            processes = [server.identity]
            require(server.socket.stat().st_mode & 0o777 == 0o600, 'control mode differs')
            with connect(server) as abandoned:
                abandoned.sendall(frame(second))
            operator(server, second, 1)
            mismatch = 'authority digest or base generation differs'
            operator(server, second + b' ', 1, approve=True, reviewed=second, reject=mismatch)
            operator(server, second, 0, approve=True, reject=mismatch)
            require(server.active.read_bytes() == original, 'unapproved candidate committed')
            probe(server, LOCAL, 48101, '192.0.2.2')
            # Lose the acknowledgement after sending a full approval. A queued
            # preview synchronises with the writer before we attempt any retry.
            with connect(server) as lost:
                lost.shutdown(socket.SHUT_RD)
                lost.sendall(frame(second, 1))
            operator(server, third, 2)
            require(server.active.read_bytes() == second, 'lost approval did not persist')
            probe(server, LOCAL, 48102, '192.0.2.12')
            operator(server, second, 1, approve=True, reject=mismatch)
            # Queue the competing writer behind an incomplete but valid frame.
            with connect(server) as first, connect(server) as second_client:
                approved = frame(third, 2)
                first.sendall(approved[:-1])
                second_client.sendall(approved)
                probe(server, LOCAL, 48103, '192.0.2.12')
                first.sendall(approved[-1:])
                winner, loser = response(first), response(second_client)
                require(winner == dict(error=None, output=f'Published authority generation 3 ({sha(third)}).')
                        and loser['output'] is None and mismatch in loser['error'], 'competing writers')
            require(server.active.read_bytes() == third, 'competing writers changed the winner')
            probe(server, LOCAL, 48104, '192.0.2.22')
            with connect(server) as cancelled:
                cancelled.sendall(frame(manifest(4), 3)[:-1])
                probe(server, LOCAL, 48105, '192.0.2.22')
                server.stop()
            require(server.active.read_bytes() == third and not server.socket.exists(),
                    'shutdown published a partial frame or kept the socket')
        with running(binary, views, **options) as server:
            processes.append(server.identity)
            probe(server, LOCAL, 48106, '192.0.2.22')
            remove = json.loads(third)
            remove['generation'] = 4
            remove['zones'] = []
            remove['views'][1]['zones'] = []
            fourth = encode(remove)
            default = ['--confirm-remove', ORIGIN]
            scoped = ['--confirm-remove-view', 'narrow', ORIGIN]
            preview = operator(server, fourth, 3)
            require(all(' '.join(args) in preview for args in (default, scoped)), 'missing removal prompt')
            for confirmations in ([], default, scoped, default + [scoped[0], 'broad', ORIGIN]):
                operator(server, fourth, 3, confirmations, approve=True,
                         reject='confirm exactly the default and scoped zone removals')
                require(server.active.read_bytes() == third, 'incorrect removal changed authority')
                probe(server, '127.0.1.1', 48107, '192.0.2.21')
                probe(server, '127.0.0.2', 48108, '192.0.2.23')
            operator(server, fourth, 3, default + scoped, approve=True)
            check_removed(server, fourth)
        with running(binary, views, **options) as server:
            processes.append(server.identity)
            check_removed(server, fourth)
        quiet(peer)
    return dict(generations=[sha(data) for data in (original, second, third, fourth)],
                processes=processes, winner=winner['output'], rejected=loser['error'])


def check_removed(server, fourth):
    require(server.active.read_bytes() == fourth, 'wrong removal generation')
    for client in ('127.0.1.1', '127.0.0.2'):
        probe(server, client, 48109, None, rd=False)
    probe(server, LOCAL, 48110, '192.0.2.22')



def catalogue(binary):
    origin = 'member.example.net.'
    owner = 'catalog.example.net.'
    independent = zone(1, 42)

    def candidate(generation, serial=None, address=None, *, takeover=False):
        zones = [dict(zone(2, 99), catalogue=owner) if takeover else independent]
        if serial is not None:
            zones.append(dict(zone(serial, address, origin), catalogue=owner))
        return encode(dict(generation=generation, zones=zones))

    def observe(expected, address):
        require(server.active.read_bytes() == expected, 'catalogue persistence changed')
        return [probe(server, LOCAL, 48201, '192.0.2.42'),
                probe(server, LOCAL, 48202, address, name='www.' + origin, rd=False)]

    initial = candidate(1)
    added = candidate(2, 4294967295, 51)
    wrapped = candidate(3, 0, 52)
    removed = candidate(4)
    with TemporaryDirectory() as work, channel() as peer:
        views = [dict(clients=LOCAL + '/32', default=target(peer))]
        options = dict(root=Path(work), control=True)
        with running(binary, views, data=initial, **options) as server:
            processes = [server.identity]
            states = [observe(initial, None)]
            operator(server, added, 1)
            operator(server, added, 1, approve=True)
            states.append(observe(added, '192.0.2.51'))
            for invalid, reason in [(candidate(3, 0, 52, takeover=True), 'zone owner changed'),
                                    (candidate(3, 4294967295, 52), 'zone serial must advance'),
                                    (candidate(3, 2147483647, 52), 'zone serial must advance')]:
                operator(server, invalid, 2, approve=True, reject=reason)
                states.append(observe(added, '192.0.2.51'))
            operator(server, wrapped, 2)
            operator(server, wrapped, 2, approve=True)
            states.append(observe(wrapped, '192.0.2.52'))
            operator(server, removed, 3)
            operator(server, removed, 3, ['--confirm-remove', origin], approve=True)
            states.append(observe(removed, None))
        with running(binary, views, **options) as server:
            processes.append(server.identity)
            states.append(observe(removed, None))
        quiet(peer)
    return dict(processes=processes, states=states,
                generations=[sha(data) for data in (initial, added, wrapped, removed)])
