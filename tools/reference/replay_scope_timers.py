"""Q027/Q043. Controlled DNS traffic, no public network or external clock oracle."""
from ipaddress import ip_address

import select
import socket
import sys
import struct
import time

from compare_policy_lists import require
from compare_resolver_ecs_wire import ecs_option, question_wire
from policy_report_wire import record_sections
from replay_resolver_service import channel, daemon, target


def opt(address, bits, scope):
    data = b'' if scope is None else ecs_option(ip_address(address), bits, scope)
    return struct.pack('!BHHIH', 0, 41, 1232, 0, len(data)) + data


def options(packet):
    records = record_sections(packet)[2]
    require(len(records) == 1 and records[0].kind == 41, 'missing OPT')
    data = records[0].data
    codes = []
    subnet = None
    while data:
        code, size = struct.unpack_from('!HH', data)
        value, data = data[4:4+size], data[4+size:]
        require(len(value) == size, 'short option')
        if code == 8:
            require(subnet is None, 'duplicate subnet')
            subnet = value
        elif code == 15:
            codes.append(struct.unpack_from('!H', value)[0])
        else:
            raise ValueError(f'unexpected option {code}')
    return subnet, codes, bool(records[0].ttl & 32768)


def listener(mode):
    if mode == 'udp':
        return channel('127.0.0.11')
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(('127.0.0.11', 0))
    sock.listen()
    sock.settimeout(4)
    return sock


def run(mode):
    require(mode in ('udp', 'tcp'), 'expected udp or tcp')
    processes = []
    with listener(mode) as peer, channel('127.0.0.2') as other:
        views = [dict(clients=f'127.0.0.{i}/32',
                      default=dict(target(peer, f'127.0.0.{20+i}'), mode=mode, ecs=True)) for i in [1, 2]]
        with daemon(peer, views=views, processes=processes, max_ecs_v4=24, max_ecs_v6=56,
                    client_ms=2000, worker_ms=1500, stale_wait_ms=200, stale_secs=120,
                    failure_secs=1, stale_retry_secs=15) as (client, addr):
            other.connect(addr)
            exercise(peer, client, other)
    print('completed process', processes[0].pid, flush=True)


def exercise(peer, client, other):
    ident = 0
    calls = 0

    def send(sock, name, address, bits):
        nonlocal ident
        ident += 1
        question = question_wire(name)
        sock.send(struct.pack('!6H', ident, 256, 1, 0, 0, 1) + question + opt(address, bits, 0))
        return sock, ident, question, address, bits

    def hold(request):
        nonlocal calls
        sock, _, question, address, bits = request
        if peer.type == socket.SOCK_STREAM:
            connection, remote = peer.accept()
            connection.settimeout(4)
            size, = struct.unpack('!H', connection.recv(2, socket.MSG_WAITALL))
            data = connection.recv(size, socket.MSG_WAITALL)
            require(len(data) == size, 'short TCP frame')
        else:
            connection = None
            data, remote = peer.recvfrom(4096)
        calls += 1
        require(remote[0] == ('127.0.0.21' if sock is client else '127.0.0.22')
                and data[12:12+len(question)].lower() == question
                and options(data) == (ecs_option(ip_address(address), bits, 0)[4:], [], True),
                f'wrong peer question, view or ECS {request[1]} {remote} {options(data)}')
        return data[:2], (remote, connection), question, address, bits

    def reply(packet, endpoint):
        remote, connection = endpoint
        if connection is None:
            peer.sendto(packet, remote)
        else:
            with connection:
                connection.sendall(struct.pack('!H', len(packet)) + packet)

    def release(work, value, scope, ttl):
        dns_id, remote, question, address, bits = work
        record = b'\xc0\x0c' + struct.pack('!HHIH4B', 1, 1, ttl, 4, 192, 0, 2, value)
        reply(dns_id + struct.pack('!5H', 0x8180, 1, 1, 0, 1) + question
                    + record + opt(address, bits, scope), remote)

    def check(request, value, scope, ttl, stale=False):
        sock, expected, question, address, bits = request
        wire = sock.recv(4096)
        records, authority, _ = record_sections(wire)
        subnet, codes, do = options(wire)
        require(struct.unpack_from('!6H', wire) == (expected, 0x8180, 1, 1, 0, 1)
                and wire[12:12+len(question)] == question and not authority
                and records[0].kind == 1 and records[0].dns_class == 1
                and records[0].data == bytes([192, 0, 2, value]) and records[0].ttl in ttl
                and subnet == ecs_option(ip_address(address), bits, scope or 0)[4:]
                and codes == ([3] if stale else []) and not do,
                f'reply {expected} expected value={value} scope={scope} ttl={ttl} stale={stale}, got {wire.hex()}')
        return records[0].ttl

    def cold(sock, name, address, bits, value, scope, ttl=60):
        request = send(sock, name, address, bits)
        release(hold(request), value, scope, ttl)
        check(request, value, scope, range(max(0, ttl-1), ttl+1))

    def quiet():
        require(not select.select([peer, client, other], [], [], 0.06)[0],
                f'extra peer call or client reply after {ident}')

    families = [('198.51.100.0', '198.51.101.0', '198.51.102.0', 24, 16),
                ('2001:db8:1::', '2001:db8:2::', '2001:db8:3::', 56, 32)]
    cases = []
    for a, b, c, bits, broad in families:
        for index, scope in enumerate([None, 0, broad, bits]):
            name = f'timer-{bits}-{index}.example'
            cold(client, name, a, bits, 1, scope, 1)
            cold(other, name, a, bits, 9, scope)
            cases.append((name, a, a if scope == bits else b, c, bits, scope))
        name = f'exact-{bits}.example'
        # Source shorter than the configured maximum, with a narrower answer scope.
        cold(client, name, a, bits-1, 4, bits)
        check(send(client, name, a, bits-1), 4, bits, range(55, 61))
        cold(client, name, a, bits, 5, bits)
        check(send(client, name, a, bits-1), 5, bits, range(55, 61))
        quiet()
    time.sleep(1.2)
    for name, a, b, c, bits, scope in cases:
        before = calls
        first = send(client, name, b, bits)
        work = hold(first)
        joined = send(client, name, b, bits)
        for request in [first, joined]:
            check(request, 1, scope, [30], True)
        quiet()
        release(work, 2, bits, 60)
        # Separate sockets allow the worker to publish before probing the next read.
        check(send(other, name, a, bits), 9, scope, range(30, 61))
        time.sleep(0.06)
        check(send(client, name, b, bits), 2, bits, range(58, 61))
        if a != b:
            for address in [c, a]:
                request = send(client, name, address, bits)
                refresh = hold(request)
                check(request, 1, scope, [30], True)
                release(refresh, 3, bits, 60)
                time.sleep(0.06)
                check(send(client, name, address, bits), 3, bits, range(58, 61))
            check(send(client, name, b, bits), 2, bits, range(55, 61))
        quiet()
        print('late', name, 'refreshes', calls-before, 'joined replies 2', flush=True)

    # Use different questions for each checkpoint. An earlier probe must not
    # reset the deadline of a later one. All names share the same two views.
    checkpoints = []
    for a, b, _, bits, broad in families:
        for exact in [False, True]:
            for delay in (0, 2, 16):
                name = f'failure-{bits}-{int(exact)}-{delay}.example'
                scope = bits if exact else broad
                cold(client, name, a, bits, 7, scope, 1)
                checkpoints.append((delay, name, a if exact else b, bits, scope, exact))
    time.sleep(1.2)
    started = {}
    for _, name, address, bits, scope, exact in checkpoints:
        request = send(client, name, address, bits)
        dns_id, remote, question, _, _ = hold(request)
        failure = dns_id + struct.pack('!5H', 0x8182, 1, 0, 0, 1) + question + opt(address, bits, 0)
        reply(failure, remote)
        started[name] = time.monotonic()
        check(request, 7, scope, [15] if exact else [30], True)
    for delay, name, address, bits, scope, exact in sorted(checkpoints):
        time.sleep(max(0, started[name] + delay - time.monotonic()))
        elapsed = time.monotonic() - started[name]
        require(delay <= elapsed < delay + 0.9, f'probe outside timer window {name} {elapsed}')
        before = calls
        request = send(client, name, address, bits)
        if delay < (15 if exact else 1):
            ttl = check(request, 7, scope, [15-delay] if exact else [30], True)
        else:
            release(hold(request), 8, bits, 60)
            ttl = check(request, 8, bits, range(59, 61))
        quiet()
        print('timer', name, 'ttl', ttl, 'peer', calls-before, flush=True)
    require((ident, calls) == (122, 70), f'unexpected full totals {ident} {calls}')
    print('scope totals', ident, calls, flush=True)


if __name__ == '__main__':
    run(sys.argv[2] if len(sys.argv) > 2 else 'udp')
