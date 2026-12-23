"""Capture live and expired shorter-source reads across two client policy views."""

import asyncio
import copy
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import time

import dns.edns
import dns.flags
import dns.message
import dns.rrset
from dns.rdatatype import A, DNSKEY, DS, to_text

import capture_expired_short_source as outside
import capture_short_source_ecs as shared
from independent_dnssec import LEAF, chain, generate as generate_chain
from replay_resolver_service import require
from short_source_views_case import (app_identity, load_spec, profiles, runner_source, source_paths, workload)


def generate(spec, now):
    variants = [('left', '192.0.2.25', spec['steps'][0]['peer_ttl']), ('right', '192.0.2.24', 120),
                ('refreshed', '192.0.2.99', 90)]
    anchor, records = generate_chain(dict(name='lab.example.com', address='192.0.2.25'), now, scoped_leaves=variants)
    require(all(chain(records[label], anchor, now) == 'secure' for label, _, _ in variants),
            'view transition independent fixture chain failed')
    return anchor, records['signed'], {label: records[label][LEAF, A] for label, _, _ in variants}


class Peer(shared.Peer):
    def __init__(self, spec, args, common, variants, *, fallback=False):
        super().__init__(spec, args, common, variants | {'narrow': variants['left']}, fallback=fallback)
        self.pending, self.release, self.completed = asyncio.Queue(), asyncio.Event(), asyncio.Event()
        self.arrivals = 0

    async def receive(self, wire, source, send_wire, transport):
        if self.fallback:
            return await super().receive(wire, source, send_wire, transport)
        self.arrivals += 1
        query = dns.message.from_wire(wire)
        question, = query.question
        require(source == '127.0.0.1' and query.flags & dns.flags.RD, 'view transition peer source or RD differs')
        if self.current == 2 and self.args.kind == 'expired' and question.rdtype == A:
            shared.base.record_raw(self.args.output, 'held-query', query_hex=wire.hex(), source=source)
            self.pending.put_nowait(hashlib.sha256(wire).hexdigest())
            await self.release.wait()
        reply = dns.message.make_response(query, recursion_available=True)
        subnets = [option for option in query.options if option.otype == dns.edns.ECS]
        require(len(subnets) <= 1, 'view transition duplicate peer ECS')
        options = []
        if question.rdtype == A:
            require(question.name == LEAF and self.current in (0, 1, 2), 'view transition unexpected leaf refetch')
            step = self.spec['steps'][self.current]
            label = {0: 'left', 1: 'right', 2: 'refreshed'}[self.current]
            if self.args.validating:
                reply.answer.extend(self.variants[label])
            else:
                reply.answer.append(dns.rrset.from_text(question.name, step['peer_ttl'], 'IN', 'A', step['peer_answer']))
            if subnets and not self.spec.get('omit_peer_ecs', False):
                options = [dns.edns.ECSOption(subnets[0].address, subnets[0].srclen, step['peer_scope'])]
        else:
            require(not subnets and question.rdtype in (DNSKEY, DS), 'view transition unexpected trust request')
            reply.answer.extend(self.common[question.name, question.rdtype])
        do = bool(query.ednsflags & dns.flags.DO)
        reply.use_edns(payload=1232, ednsflags=dns.flags.DO if do else 0, options=options)
        response = reply.to_wire()
        row = dict(name=question.name.to_text(), type=to_text(question.rdtype), source=source,
                   rd=True, cd=bool(query.flags & dns.flags.CD), do=do,
                   ecs=None if not subnets else dict(address=subnets[0].address, source=subnets[0].srclen, scope=subnets[0].scopelen),
                   options=[dict(code=int(option.otype), data=option.to_wire().hex()) for option in query.options],
                   query_sha256=hashlib.sha256(wire).hexdigest(), reply_sha256=hashlib.sha256(response).hexdigest())
        self.queries.append(row)
        connection = None if transport == 'udp' else shared.encrypted.CONNECTION.get()
        shared.base.record_raw(self.args.output, 'peer-exchange', connection=connection,
                               query_hex=wire.hex(), response_hex=response.hex())
        if connection is not None:
            self.connections[connection]['requests'] += 1
            self.exchanges.append(dict(connection=connection, transport='tcp' if self.args.transport == 'tcp' else transport,
                                       query_sha256=row['query_sha256'], reply_sha256=row['reply_sha256']))
        await send_wire(response)
        if self.current == 2 and self.arrivals == len(self.queries):
            self.completed.set()


def original_settings(args, spec, common, *, copy_function):
    baseline, command, env = shared.base.original_settings(args, spec, common, copy_function=copy_function)
    baseline = copy.deepcopy(baseline)
    app = app_identity()
    path = Path(os.environ['TDNS_REFERENCE_ADVANCED_FORWARDING'])
    require(hashlib.sha256(path.read_bytes()).hexdigest() == app['sha256'], 'view transition app assembly differs')
    copy_function(path, args.output / 'bin/AdvancedForwardingApp.dll')
    baseline['provenance']['assemblies'].append(app)
    inputs = json.loads((args.output / 'inputs.json').read_bytes())
    inputs.update(app_sha256=app['sha256'], view_clients=spec['view_clients'])
    (args.output / 'inputs.json').write_text(json.dumps(inputs, indent=2) + '\n')
    return baseline, command, env


def native_settings(args, spec, anchor):
    command = outside.native_settings(args, spec, anchor)
    path = args.output / 'resolver.json'
    config = json.loads(path.read_bytes())
    second = copy.deepcopy(config['views'][0])
    second['clients'] = spec['view_clients'][1] + ('/32' if args.family == 4 else '/128')
    config['views'].append(second)
    path.write_text(json.dumps(config))
    return command


def observed_reply(peer, args, step, query, reply, wire):
    result = shared.reply_row(peer, args, step, query, reply, wire)
    result.update(peer_queries=peer.arrivals, peer_completed_exchanges=len(peer.queries))
    return result


async def schedule(peer, args, process=None):
    spec, replies, retained = peer.spec, [], []
    authority = await shared.control(peer, args.family, spec['authority']['name'], 29999, authority=True)
    for index, step in enumerate(spec['steps']):
        peer.current = index
        if index == 2 and args.kind == 'expired':
            started = time.monotonic_ns()
            await asyncio.sleep(spec['wait_before_lookup_ms'] / 1000)
            expiry_wait_ms = (time.monotonic_ns() - started) // 1_000_000
            if process is not None:
                retained.append(await shared.base.snapshot(process, args.output))
        query = dns.message.make_query(spec['name'], A, payload=spec['udp_limit'], want_dnssec=True,
                                       options=[dns.edns.ECSOption(step['address'], step['source'])])
        query.id = spec['first_id'] + index
        with ExitStack() as stack:
            client = shared.channel(stack, args.family, step['client_bind'])
            await asyncio.get_running_loop().sock_sendto(client, query.to_wire(), shared.listener(args.family))
            if index != 2 or args.kind != 'expired':
                reply, wire = await shared.receive(client, query, args.family)
                result = observed_reply(peer, args, step, query, reply, wire)
                await asyncio.sleep(spec['observation_ms'] / 1000)
            else:
                held_hash = await asyncio.wait_for(peer.pending.get(), 5)
                started = time.monotonic_ns()
                result, reply_ms = None, None
                try:
                    wire, source = await asyncio.wait_for(asyncio.get_running_loop().sock_recvfrom(client, 8192), .850)
                except asyncio.TimeoutError:
                    pass
                else:
                    reply_ms = (time.monotonic_ns() - started) // 1_000_000
                    reply = dns.message.from_wire(wire)
                    require(source[:2] == shared.listener(args.family) and query.is_response(reply),
                            'view transition stale reply correlation differs')
                    result = observed_reply(peer, args, step, query, reply, wire)
                    await asyncio.sleep(max(0, (.850 - reply_ms / 1000)))
                witness = dict(expiry_wait_ms=expiry_wait_ms, held_ms=(time.monotonic_ns() - started) // 1_000_000,
                               client_before_peer_release=result is not None, client_reply_ms=reply_ms,
                               held_query_sha256=held_hash, arrivals_before_release=peer.arrivals,
                               completed_before_release=len(peer.queries))
                shared.base.record_raw(args.output, 'view-held-observation', value=witness)
                peer.release.set()
                if result is None:
                    reply, wire = await shared.receive(client, query, args.family)
                    result = observed_reply(peer, args, step, query, reply, wire)
                await asyncio.wait_for(peer.completed.wait(), 5)
                await asyncio.sleep(spec['settle_ms'] / 1000)
                result['held'] = witness
        replies.append(result)
        if process is not None:
            retained.append(await shared.base.snapshot(process, args.output))
    require(peer.pending.empty() and peer.arrivals == len(peer.queries), 'view transition refresh work remains pending')
    return authority, replies, retained


class Views(shared.Live):
    load_spec = staticmethod(load_spec)
    workload = staticmethod(workload)
    source_paths = staticmethod(source_paths)
    profiles = staticmethod(profiles)
    runner_source = staticmethod(runner_source)
    generate = staticmethod(generate)
    native_settings = staticmethod(native_settings)
    original_settings = staticmethod(original_settings)
    schedule = staticmethod(schedule)
    Peer = Peer
    worker = Path(__file__).resolve()


if __name__ == '__main__':
    shared.main(Views)
