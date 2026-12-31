"""Capture Q043 signed scope selection over native encrypted forwarding."""

import argparse
import asyncio
from contextlib import ExitStack
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import time

import cryptography
import dns.edns
import dns.flags
import dns.message
from dns.rdatatype import A, RRSIG, to_text

from check_bind_ipv6_forwarding import build_daemon, service, sha256
from check_signed_ecs_overlap import (
    CLIENTS, EXACT_VARIANTS, NAME, SCHEDULES, SOURCES, SUBNETS, TTL, answer,
    check_schedule, network, scoped_schedule, verify,
)
from compare_resolver_validation_ecs import option_rows
from independent_dnssec import LEAF, chain, generate, verify as verify_signature
from observe_bind_ecs_views import POOL, PROBE, ROOT, git, overlay
from policy_report_wire import record_sections
from replay_daemon_dnssec import certificates
from replay_native_stale_referral import require_isolated_namespace
from replay_resolver_service import require
from runtime_source import capture_runtime_source


CAPTURE_CHECKOUT_PATHS = (
    # This capture creates its signed zones in temporary storage and does not
    # read evidence fixtures. Keep archived evidence out of the scratch tree.
    'crates', 'vendor', '.cargo', 'tools/reference',
)


class Peer:
    def __init__(self, records, *, allow_unscoped_leaf=False):
        self.records = records
        self.allow_unscoped_leaf = allow_unscoped_leaf
        self.queries = []
        self.pending = asyncio.Queue()
        self.errors = []

    async def receive(self, wire, source, send_wire, transport):
        view = SOURCES.index(source)
        query = dns.message.from_wire(wire)
        item, = query.question
        subnet = [o for o in query.options if o.otype == dns.edns.ECS]
        require(query.flags & dns.flags.RD and query.flags & dns.flags.CD
                and query.ednsflags & dns.flags.DO, 'unexpected validation flags on encrypted peer')
        row = dict(source=source, name=item.name.to_text(), type=to_text(item.rdtype),
                   ecs=None, transport=transport, rd=bool(query.flags & dns.flags.RD),
                   cd=bool(query.flags & dns.flags.CD), do=bool(query.ednsflags & dns.flags.DO))
        self.queries.append(row)
        if item.rdtype == A:
            require(item.name == LEAF and (len(subnet) == 1 or (not subnet and self.allow_unscoped_leaf)),
                    'unexpected A query name or ECS count')
            ecs = subnet[0] if subnet else None
            if ecs is not None:
                require(ecs.scopelen == 0, 'unexpected nonzero A query scope')
                row['ecs'] = str(ipaddress.ip_network((ecs.address, ecs.srclen)))
                if ecs.srclen == 0:
                    options = next(rr.data for rr in record_sections(wire)[2] if rr.kind == 41)
                    body, = (body for code, body in option_rows(options) if code == dns.edns.ECS)
                    row['ecs_wire'] = body.hex()
            self.pending.put_nowait((view, ecs, query, send_wire))
        else:
            require(not subnet, 'ECS reached a trust-chain query')
            await self.respond(query, send_wire, self.records['signed'][item.name, item.rdtype])

    async def dot(self, reader, writer):
        async def send(wire):
            writer.write(len(wire).to_bytes(2) + wire)
            await writer.drain()

        try:
            source = writer.get_extra_info('peername')[0]
            while not reader.at_eof():
                size = int.from_bytes(await reader.readexactly(2))
                await self.receive(await reader.readexactly(size), source, send, 'dot')
        except asyncio.IncompleteReadError as error:
            if error.partial:
                self.errors.append('truncated DoT request')
        except Exception as error:
            self.errors.append(str(error))
        finally:
            writer.close()

    async def doh(self, reader, writer):
        from functools import partial
        from h2.config import H2Configuration
        from h2.connection import H2Connection
        from h2.events import DataReceived, RequestReceived, StreamEnded, StreamReset

        conn = H2Connection(config=H2Configuration(client_side=False, header_encoding='ascii'))

        async def send(stream, wire):
            conn.send_headers(stream, [(':status', '200'), ('content-type', 'application/dns-message'),
                                       ('content-length', str(len(wire)))])
            conn.send_data(stream, wire, end_stream=True)
            writer.write(conn.data_to_send())
            await writer.drain()

        try:
            require(writer.get_extra_info('ssl_object').selected_alpn_protocol() == 'h2',
                    'DoH peer did not negotiate HTTP/2')
            source = writer.get_extra_info('peername')[0]
            conn.initiate_connection()
            writer.write(conn.data_to_send())
            await writer.drain()
            bodies = {}
            while data := await reader.read(8192):
                for event in conn.receive_data(data):
                    if isinstance(event, RequestReceived):
                        headers = dict(event.headers)
                        require(headers[':method'] == 'POST' and headers[':path'] == '/dns-query'
                                and headers.get('content-type') == 'application/dns-message',
                                'unexpected DoH request')
                        bodies[event.stream_id] = bytearray()
                    elif isinstance(event, DataReceived):
                        body = bodies[event.stream_id]
                        body.extend(event.data)
                        require(len(body) <= 4096, 'DoH fixture request exceeded its body budget')
                        conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                    elif isinstance(event, StreamEnded):
                        await self.receive(bytes(bodies.pop(event.stream_id)), source,
                                           partial(send, event.stream_id), 'h2')
                    elif isinstance(event, StreamReset):
                        bodies.pop(event.stream_id, None)
                writer.write(conn.data_to_send())
                await writer.drain()
        except Exception as error:
            self.errors.append(str(error))
        finally:
            writer.close()

    @staticmethod
    async def respond(query, send_wire, records, ecs=None):
        reply = dns.message.make_response(query, recursion_available=True)
        reply.answer.extend(records)
        if ecs is not None:
            reply.use_edns(options=[ecs])
        await send_wire(reply.to_wire())


async def send(client, destination, address, source=None):
    prefix = ipaddress.ip_address(address).max_prefixlen if source is None else source
    option = dns.edns.ECSOption(address, prefix)
    message = dns.message.make_query(LEAF, A, want_dnssec=True, payload=1232, options=[option])
    await asyncio.get_running_loop().sock_sendto(client, message.to_wire(), destination)
    return message


async def receive_signed(client, destination, query, peer):
    wire, source = await asyncio.wait_for(asyncio.get_running_loop().sock_recvfrom(client, 4096), 4)
    reply = dns.message.from_wire(wire)
    require(source == destination and query.is_response(reply) and not reply.authority
            and not reply.additional, 'signed ECS reply source or sections differ')
    require(len(reply.answer) == 2, f'unexpected signed ECS reply: {reply}; peer: {peer.errors}')
    rrset, signature = reply.answer
    require(rrset.name == signature.name == LEAF and rrset.rdtype == A and signature.rdtype == RRSIG
            and len(rrset) == len(signature) == 1, 'signed overlap reply records differ')
    verify_signature((rrset, signature), LEAF, peer.records['signed'], int(time.time()))
    return reply, rrset


async def read(client, destination, query, peer, phase, view, started):
    reply, rrset = await receive_signed(client, destination, query, peer)
    require(reply.flags & dns.flags.AD, 'signed overlap reply lacks AD')
    ecs, = reply.options
    request_ecs, = query.options
    require(ecs.otype == dns.edns.ECS and ecs.address == request_ecs.address
            and ecs.srclen == request_ecs.srclen, 'signed overlap reply ECS echo differs')
    return dict(phase=phase, view=view, client=ecs.address, address=rrset[0].address, scope=ecs.scopelen,
                source=ecs.srclen,
                ttl=rrset.ttl, ad=True, rcode=reply.rcode(), peer_queries=len(peer.queries),
                elapsed_ms=(time.monotonic_ns() - started) // 1_000_000)


async def read_schedule(peer, destination, family, first):
    lower, upper, broad, narrow = SUBNETS[family]
    cap_networks = {str(ipaddress.ip_network((address, narrow), strict=False)): variant
                    for address, variant in ((lower, 'narrow'), (upper, 'broad'))}
    scopes = dict(narrow=narrow, broad=broad)
    order = (first, next(v for v in scopes if v != first))
    replies = []
    started = time.monotonic_ns()
    # Use fresh sockets per view while allowing both A requests to remain pending.
    for view, source in enumerate(CLIENTS):
        with ExitStack() as stack:
            sockets = {}
            for name in scopes:
                client = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                client.bind((source, 0))
                client.setblocking(False)
                sockets[name] = client
            sent = {name: await send(sockets[name], destination, address)
                    for name, address in (('narrow', lower), ('broad', upper))}
            held = {}
            for _ in sent:
                observed_view, ecs, query, send_wire = await asyncio.wait_for(peer.pending.get(), 4)
                network = str(ipaddress.ip_network((ecs.address, ecs.srclen)))
                require(observed_view == view and ecs.srclen == narrow and network in cap_networks,
                        'wrong cold peer query or route')
                held[cap_networks[network]] = (ecs, query, send_wire)
            for name in order:
                ecs, query, send_wire = held[name]
                await peer.respond(query, send_wire, peer.records[f'{view}-{name}'][LEAF, A],
                                   dns.edns.ECSOption(ecs.address, ecs.srclen, scopes[name]))
                replies.append(await read(sockets[name], destination, sent[name], peer, 'cold', view, started))
    for phase in ('overlap', 'expiry'):
        if phase == 'expiry':
            latest = max(row['elapsed_ms'] for row in replies if row['phase'] == 'cold'
                         and row['scope'] == narrow)
            age = (time.monotonic_ns() - started) / 1e9 - latest / 1000
            await asyncio.sleep(max(0, TTL['narrow'] + 0.1 - age))
        for view, source in enumerate(CLIENTS):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.bind((source, 0))
                client.setblocking(False)
                query = await send(client, destination, lower)
                replies.append(await read(client, destination, query, peer, phase, view, started))
    return replies


async def read_scoped_schedule(peer, destination, family, schedule):
    replies = []
    started = time.monotonic_ns()
    cap, reads = scoped_schedule(family, schedule)
    for step in reads:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.bind((CLIENTS[step.view], 0))
            client.setblocking(False)
            query = await send(client, destination, step.client, step.source)
            if step.cold:
                view, ecs, request, send_wire = await asyncio.wait_for(peer.pending.get(), 4)
                expected_prefix = min(step.source, cap)
                require(view == step.view and ecs.srclen == expected_prefix
                        and network(ecs.address, ecs.srclen) == network(step.client, expected_prefix),
                        'wrong scoped cold peer query or route')
                await peer.respond(request, send_wire, peer.records[f'{view}-{step.variant}'][LEAF, A],
                                   dns.edns.ECSOption(ecs.address, ecs.srclen, step.scope))
            replies.append(await read(client, destination, query, peer, step.phase, step.view, started))
    return replies


async def trial(daemon, family, first, observed, transport, schedule):
    require_isolated_namespace()
    for source in SOURCES:
        subprocess.run(['ip', '-6', 'addr', 'add', source + '/128', 'dev', 'lo', 'nodad'], check=True)
    now = int(time.time())
    if schedule == 'overlap':
        lifetimes = TTL
    elif schedule == 'zero-cap':
        lifetimes = {'broad': TTL['broad']}
    else:
        lifetimes = dict.fromkeys(EXACT_VARIANTS, TTL['broad'])
    variants = [(f'{view}-{kind}', answer(view, kind), ttl)
                for view in range(len(CLIENTS)) for kind, ttl in lifetimes.items()]
    anchor, records = generate(dict(name=NAME[:-1], address='192.0.2.99'), now, scoped_leaves=variants)
    for label, _, _ in variants:
        require(chain(records[label], anchor, now) == 'secure', 'independent scope signature check failed')
    peer = Peer(records)
    with tempfile.TemporaryDirectory() as path:
        root = Path(path)
        env = certificates(root)
        subprocess.run(['openssl', 'x509', '-inform', 'DER', '-in', 'cert.der', '-out', 'cert.pem'],
                       cwd=root, check=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(root / 'cert.pem', root / 'leaf.key')
        context.set_alpn_protocols(['h2' if transport == 'doh' else 'dot'])
        handler = peer.doh if transport == 'doh' else peer.dot
        async with await asyncio.start_server(handler, '::1', 8854, ssl=context):
            views = [dict(clients=client + '/32', require_pq_dnssec=bool(view), default=dict(
                mode='https' if transport == 'doh' else 'tls', address='[::1]:8854',
                source=SOURCES[view], tls_name='peer.lab.example.com',
                ecs=True, validate=True, fixture_key=list(anchor))) for view, client in enumerate(CLIENTS)]
            cap = 0 if schedule == 'zero-cap' else SUBNETS[family][3]
            config = dict(views=views, limits={f'max_ecs_v{family}': cap})
            (root / 'resolver.json').write_text(json.dumps(config))
            log = root / 'daemon.log'
            command = [daemon, '--admin-listen', '127.0.0.1:0', '--dns-listen', '127.0.0.1:15354',
                       '--resolver-config', 'resolver.json']
            with service(command, root, log, env) as process:
                for _ in range(100):
                    require(process.poll() is None, 'signed overlap daemon exited before readiness')
                    if 'DNS listening on 127.0.0.1:15354' in log.read_text():
                        break
                    await asyncio.sleep(0.01)
                else:
                    raise ValueError('signed overlap daemon readiness timed out')
                require(Path(f'/proc/{process.pid}/exe').samefile(daemon), 'unexpected daemon executable')
                destination = ('127.0.0.1', 15354)
                if schedule == 'overlap':
                    replies = await read_schedule(peer, destination, family, first)
                else:
                    replies = await read_scoped_schedule(peer, destination, family, schedule)
                await asyncio.sleep(0.05)
                require(not peer.errors and peer.pending.empty(),
                        f'unexpected encrypted peer work: {peer.errors}')
            marker = 'synthetic-bind-ecs-cache '
            rows = [json.loads(line.removeprefix(marker)) for line in log.read_text().splitlines()
                    if line.startswith(marker)]
            result = dict(family=family, first=first, daemon_pid=process.pid, replies=replies,
                          namespace=os.readlink('/proc/self/ns/net'),
                          outer_namespace=os.environ['TDNS_STALE_PARENT_NETNS'],
                          anchor_sha256=hashlib.sha256(anchor).hexdigest(),
                          queries=peer.queries, cache=rows)
            check_schedule(result, observed, 'h2' if transport == 'doh' else 'dot', schedule,
                           require_wire=True)
            return result


def capture(profiles):
    commit = git('rev-parse', 'HEAD')
    runtime = capture_runtime_source(ROOT, commit)
    require(not git('status', '--porcelain', '--untracked-files=all', '--', 'tools/reference'),
            'commit signed overlap tools before measuring')
    metadata = dict(case='S05-ECS-001', source_commit=commit, runtime_source=runtime,
                    tools_tree=git('rev-parse', f'{commit}:tools/reference'),
                    dnspython=dns.__version__, cryptography=cryptography.__version__)
    records = [dict(metadata, transport=transport, schedule=schedule)
               for transport, schedule in profiles]
    for record in records:
        if record['transport'] == 'doh':
            import h2
            record['h2'] = h2.__version__
    env = dict(os.environ, TDNS_STALE_PARENT_NETNS=os.readlink('/proc/self/ns/net'))
    with tempfile.TemporaryDirectory(prefix='signed-ecs-overlap-') as scratch:
        worktree = Path(scratch) / 'source'
        # A normal worktree copies every tracked evidence artifact before Cargo
        # starts. Keep only the daemon and replay inputs needed here; later
        # evidence slices are not build inputs and can occupy several gigabytes.
        git('worktree', 'add', '--detach', '--no-checkout', str(worktree), commit)
        subprocess.run(
            ['git', '-C', str(worktree), 'sparse-checkout', 'set', '--cone',
             *CAPTURE_CHECKOUT_PATHS], cwd=ROOT, check=True,
            stdout=subprocess.DEVNULL,
        )
        subprocess.run(
            ['git', '-C', str(worktree), 'checkout', '--detach', commit],
            cwd=ROOT, check=True, stdout=subprocess.DEVNULL,
        )
        try:
            for role in ('stock', 'observer'):
                target = worktree / POOL
                if role == 'observer':
                    target.write_text(overlay(target.read_text(), (worktree / PROBE).read_text()))
                    overlay_digest = sha256(target)
                    for record in records:
                        record['overlay_sha256'] = overlay_digest
                daemon = build_daemon(worktree)
                digest = sha256(daemon)
                for record in records:
                    transport, schedule = record['transport'], record['schedule']
                    trials = capture_trials(daemon, transport, schedule, role == 'observer', env)
                    record[role] = dict(daemon_sha256=digest, trials=trials)
                require(sha256(daemon) == digest, 'signed overlap daemon executable changed')
        finally:
            git('worktree', 'remove', '--force', str(worktree))
    require(git('rev-parse', 'HEAD') == commit
            and not git('status', '--porcelain', '--untracked-files=all', '--', 'tools/reference'),
            'signed overlap capture tools changed')
    for record in records:
        verify(record)
    return records


def capture_trials(daemon, transport, schedule, observed, env):
    orders = TTL if schedule == 'overlap' else (None,)
    base = ['unshare', '--user', '--map-root-user', '--net', '--', sys.executable,
            '-B', __file__, '--daemon', daemon, '--transport', transport, '--schedule', schedule]
    if observed:
        base.append('--observe')
    trials = []
    for family in SUBNETS:
        for first in orders:
            command = [*base, '--family', str(family)]
            if first is not None:
                command.extend(['--first', first])
            for _ in range(2):
                trials.append(json.loads(subprocess.check_output(command, timeout=30, env=env)))
    return trials


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--transport', choices=('dot', 'doh'))
    parser.add_argument('--schedule', choices=SCHEDULES)
    parser.add_argument('--matrix', action='store_true', help='capture the selected schedules over DoT and DoH')
    parser.add_argument('--daemon', type=Path, help=argparse.SUPPRESS)
    parser.add_argument('--family', type=int, choices=SUBNETS, help=argparse.SUPPRESS)
    parser.add_argument('--first', choices=TTL, help=argparse.SUPPRESS)
    parser.add_argument('--observe', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.matrix:
        if args.daemon or args.transport:
            parser.error('--matrix captures both transports')
        schedules = (args.schedule,) if args.schedule else SCHEDULES
        result = capture([(transport, schedule) for transport in ('dot', 'doh')
                          for schedule in schedules])
    else:
        transport, schedule = args.transport or 'dot', args.schedule or 'overlap'
        if args.daemon:
            require(args.family is not None and (args.first is not None) == (schedule == 'overlap'),
                    'signed ECS child needs a family and an overlap order when applicable')
            result = asyncio.run(trial(args.daemon.resolve(), args.family, args.first, args.observe,
                                       transport, schedule))
        else:
            result, = capture([(transport, schedule)])
    print(json.dumps(result, separators=(',', ':')))
