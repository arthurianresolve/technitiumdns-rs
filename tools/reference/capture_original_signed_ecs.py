"""Replay signed ECS scopes through the pinned Technitium server."""

import argparse
import asyncio
from contextlib import AsyncExitStack, ExitStack, asynccontextmanager
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time

import dns.dnssec
import dns.name
from dns.rdatatype import A, DNSKEY

from check_signed_ecs_overlap import (
    CLIENTS, EXACT_VARIANTS, NAME, SCHEDULES, SOURCES, SUBNETS, TTL, answer, network,
    scoped_schedule,
)
from independent_dnssec import LEAF, chain, generate
from observe_bind_ecs_views import ROOT
from replay_daemon_dnssec import certificates
from replay_native_stale_referral import require_isolated_namespace
from replay_signed_ecs_overlap import Peer, receive_signed, require, send


MANIFEST = ROOT / 'evidence/s00/review-2026-12-15/reproduction.json'
COMMON = ROOT / 'evidence/s04/core-wire-reference.json'
VALIDATION = ROOT / 'evidence/s05/resolver-validation-ecs-reference.json'
HOST = 'peer.lab.example.com'
PEER = '2001:db8::11'
DESTINATIONS = (('127.0.0.51', 54058), ('127.0.0.52', 54058))


async def read_json(stream):
    line = await asyncio.wait_for(stream.readline(), 5)
    require(line, 'pinned resolver closed its observation stream')
    return json.loads(line)


@asynccontextmanager
async def original(dotnet, runner, folder, env, profile, view):
    root = folder / f'view-{view}'
    root.mkdir()
    baseline = json.loads(VALIDATION.read_bytes())
    bouncy = next(row['sha256'] for row in baseline['provenance']['assemblies']
                  if row['identity'].startswith('BouncyCastle.Cryptography, '))
    family, transport, schedule = profile
    inputs = root / 'inputs.json'
    peer_url = f'https://{HOST}:8854/dns-query' if transport == 'doh' else f'tls://{HOST}:8854'
    inputs.write_text(json.dumps(dict(
        name=NAME[:-1], zone=NAME.rstrip('.').split('.', 1)[1], case='S05-ECS-001',
        signed_scope_view=view, transport='https' if transport == 'doh' else 'tls',
        peer=f'{peer_url} ([{PEER}]:8854)', ecs_family=family,
        max_source=0 if schedule == 'zero-cap' else SUBNETS[family][3],
        observation_ms=0, first_id=1, udp_limit=1232, bouncy_castle_sha256=bouncy,
        trials=[dict(scenario=schedule, validation=True)])))
    log = root / 'reference.log'
    with log.open('wb') as stderr:
        process = await asyncio.create_subprocess_exec(
            dotnet, runner, os.environ['TDNS_STALE_PARENT_NETNS'], MANIFEST, COMMON, inputs,
            '0', root, root / 'unused-trace', env=env, stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE, stderr=stderr)
        try:
            identity = await read_json(process.stdout)
            require(identity['process'] == process.pid and identity['validation'] is True
                    and identity['assemblies'] == baseline['provenance']['assemblies'],
                    'pinned resolver identity differs')
            yield process, identity
            process.stdin.write(b'stop\n')
            await process.stdin.drain()
            require(await asyncio.wait_for(process.wait(), 5) == 0, 'pinned resolver shutdown failed')
        except Exception:
            print(log.read_text(), file=sys.stderr)
            raise
        finally:
            if process.returncode is None:
                process.kill()
                await process.wait()


def client_socket(view):
    client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    client.bind((CLIENTS[view], 0))
    client.setblocking(False)
    return client


async def observe(client, query, peer, view, phase, prefix, address, process, started, fallback=None):
    exchange = asyncio.create_task(receive_signed(client, DESTINATIONS[view], query, peer))
    pending = asyncio.create_task(peer.pending.get()) if fallback else None
    try:
        if pending is not None:
            await asyncio.wait((exchange, pending), return_when=asyncio.FIRST_COMPLETED)
            if pending.done():
                require(not exchange.done(), 'pinned client reply raced an unexpected peer request')
                await release(peer, pending.result(), view, *fallback)
        reply, rrset = await exchange
    finally:
        if pending is not None and not pending.done():
            pending.cancel()
        if not exchange.done():
            exchange.cancel()
    ecs = [option for option in reply.options if option.otype == dns.edns.ECS]
    require(len(ecs) <= 1, 'pinned scope reply carried duplicate ECS options')
    elapsed = (time.monotonic_ns() - started) // 1_000_000
    process.stdin.write(b'snapshot\n')
    await process.stdin.drain()
    return dict(view=view, phase=phase, request=dict(address=address, source=prefix),
                address=rrset[0].address, ttl=rrset.ttl, ad=bool(reply.flags & dns.flags.AD),
                rcode=reply.rcode(),
                ecs=dict(address=ecs[0].address, source=ecs[0].srclen, scope=ecs[0].scopelen) if ecs else None,
                peer_queries=len(peer.queries), elapsed_ms=elapsed, retained=await read_json(process.stdout))


async def release(peer, held, view, variant, scope):
    actual_view, ecs, query, send_wire = held
    require(actual_view == view, 'pinned scope query reached another view peer')
    option = dns.edns.ECSOption(ecs.address, ecs.srclen, scope) if ecs is not None else None
    await peer.respond(query, send_wire, peer.records[f'{view}-{variant}'][LEAF, A],
                       option)


async def overlap(peer, processes, family, first):
    lower, upper, broad, narrow = SUBNETS[family]
    hosts = dict(narrow=lower, broad=upper)
    scopes = dict(narrow=narrow, broad=broad)
    subnets = {network(host, narrow): kind for kind, host in hosts.items()}
    order = (first, 'broad' if first == 'narrow' else 'narrow')
    prefix = 32 if family == 4 else 128
    rows = []
    started = time.monotonic_ns()
    for view, process in enumerate(processes):
        destination = DESTINATIONS[view]
        with ExitStack() as stack:
            clients = {kind: stack.enter_context(client_socket(view)) for kind in hosts}
            sent = {kind: await send(clients[kind], destination, address) for kind, address in hosts.items()}
            held = {}
            for _ in sent:
                request = await asyncio.wait_for(peer.pending.get(), 4)
                ecs = request[1]
                held[subnets[network(ecs.address, ecs.srclen)]] = request
            for kind in order:
                await release(peer, held[kind], view, kind, scopes[kind])
                rows.append(await observe(clients[kind], sent[kind], peer, view, 'cold', prefix,
                                          hosts[kind], process, started))
    for phase, variant in (('overlap', 'narrow'), ('expiry', 'broad')):
        if phase == 'expiry':
            latest = max(row['elapsed_ms'] for row in rows if row['phase'] == 'cold'
                         and row['request']['address'] == lower)
            age = (time.monotonic_ns() - started) / 1e9 - latest / 1000
            await asyncio.sleep(max(0, TTL['narrow'] + 0.1 - age))
        for view, process in enumerate(processes):
            with client_socket(view) as client:
                sent = await send(client, DESTINATIONS[view], lower)
                rows.append(await observe(client, sent, peer, view, phase, prefix, lower, process,
                                          started, (variant, scopes[variant])))
    return rows


async def scoped(peer, processes, family, schedule):
    rows = []
    started = time.monotonic_ns()
    _, reads = scoped_schedule(family, schedule)
    for step in reads:
        with client_socket(step.view) as client:
            query = await send(client, DESTINATIONS[step.view], step.client, step.source)
            rows.append(await observe(client, query, peer, step.view, step.phase, step.source,
                                      step.client, processes[step.view], started, (step.variant, step.scope)))
    return rows


async def trial(dotnet, runner_src, profile, first):
    require_isolated_namespace()
    for source in (*SOURCES, PEER):
        subprocess.run(['ip', '-6', 'addr', 'add', source + '/128', 'dev', 'lo', 'nodad'], check=True)
    family, transport, schedule = profile
    if schedule == 'overlap':
        lifetimes = TTL
    elif schedule == 'zero-cap':
        lifetimes = {'broad': TTL['broad']}
    else:
        lifetimes = dict.fromkeys(EXACT_VARIANTS, TTL['broad'])
    variants = [(f'{view}-{kind}', answer(view, kind), ttl)
                for view in range(len(CLIENTS)) for kind, ttl in lifetimes.items()]
    now = int(time.time())
    anchor, records = generate(dict(name=NAME[:-1], address='192.0.2.99'), now, scoped_leaves=variants)
    for label, _, _ in variants:
        require(chain(records[label], anchor, now) == 'secure', 'pinned fixture chain failed independent validation')
    root_key = records['signed'][dns.name.root, DNSKEY][0][0]
    ds = dns.dnssec.make_ds(dns.name.root, root_key, 'SHA256')
    with tempfile.TemporaryDirectory() as path:
        root = Path(path)
        env = dict(certificates(root), NO_PROXY='*', DOTNET_ROOT=str(dotnet.parent))
        runner = shutil.copytree(runner_src, root / 'bin') / 'ResolverValidation.dll'
        (runner.parent / 'root-anchors.xml').write_text(
            f'<TrustAnchor><KeyDigest><KeyTag>{ds.key_tag}</KeyTag><Algorithm>15</Algorithm>'
            f'<DigestType>2</DigestType><Digest>{ds.digest.hex()}</Digest></KeyDigest></TrustAnchor>')
        subprocess.run(['openssl', 'x509', '-inform', 'DER', '-in', 'cert.der', '-out', 'cert.pem'],
                       cwd=root, check=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(root / 'cert.pem', root / 'leaf.key')
        context.set_alpn_protocols(['h2' if transport == 'doh' else 'dot'])
        peer = Peer(records, allow_unscoped_leaf=schedule == 'zero-cap')
        async with AsyncExitStack() as stack:
            handler = peer.doh if transport == 'doh' else peer.dot
            await stack.enter_async_context(await asyncio.start_server(handler, PEER, 8854, ssl=context))
            pairs = [await stack.enter_async_context(original(dotnet, runner, root, env, profile, view))
                     for view in range(len(CLIENTS))]
            processes, identities = zip(*pairs, strict=True)
            if schedule == 'overlap':
                rows = await overlap(peer, processes, family, first)
            else:
                rows = await scoped(peer, processes, family, schedule)
            await asyncio.sleep(0.05)
            require(not peer.errors and peer.pending.empty() and rows[-1]['peer_queries'] == len(peer.queries),
                    f'unexpected pinned encrypted peer work: {peer.errors}')
            return dict(family=family, transport=transport, schedule=schedule, first=first, rows=rows,
                        identities=identities, queries=peer.queries, anchor_sha256=hashlib.sha256(anchor).hexdigest(),
                        namespace=os.readlink('/proc/self/ns/net'),
                        outer_namespace=os.environ['TDNS_STALE_PARENT_NETNS'])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dotnet', type=Path, required=True)
    parser.add_argument('--runner', type=Path, required=True)
    parser.add_argument('--transport', choices=('dot', 'doh'), required=True)
    parser.add_argument('--schedule', choices=SCHEDULES, required=True)
    parser.add_argument('--family', type=int, choices=SUBNETS, required=True)
    parser.add_argument('--first', choices=TTL)
    args = parser.parse_args()
    require((args.first is not None) == (args.schedule == 'overlap'), 'pinned capture needs an overlap order')
    record = asyncio.run(trial(args.dotnet.resolve(), args.runner.resolve(),
                               (args.family, args.transport, args.schedule), args.first))
    print(json.dumps(record, separators=(',', ':')))
