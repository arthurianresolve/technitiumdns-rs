"""Measure outside-client exclusion while an expired narrow answer remains retained."""

import asyncio
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import time

import dns.edns
import dns.message
import dns.rrset
from dns.rdatatype import A

import capture_short_source_ecs as shared
from expired_short_source_case import load_spec, parent, profiles, runner_source, source_paths, workload
from independent_dnssec import LEAF, chain, generate as generate_chain
from replay_resolver_service import require


def generate(spec, now):
    variants = [('narrow', '192.0.2.25', spec['steps'][0]['peer_ttl']),
                ('global', '192.0.2.99', spec['steps'][1]['peer_ttl'])]
    anchor, records = generate_chain(dict(name='lab.example.com', address='192.0.2.25'), now, scoped_leaves=variants)
    require(all(chain(records[label], anchor, now) == 'secure' for label, _, _ in variants),
            'expired shorter-source independent fixture failed')
    return anchor, records['signed'], {label: records[label][LEAF, A] for label, _, _ in variants}


class Peer(shared.Peer):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.pending, self.release = asyncio.Queue(), asyncio.Event()

    def leaf_records(self, step, name):
        if self.args.position == 'legacy' or not self.args.validating:
            return (dns.rrset.from_text(name, step['peer_ttl'], 'IN', 'A', step['peer_answer']),)
        return self.variants['narrow' if self.current == 0 else 'global']

    async def receive(self, wire, source, send_wire, transport):
        query = dns.message.from_wire(wire)
        question, = query.question
        if not self.fallback and question.rdtype == A and self.current == 1:
            step = self.spec['steps'][1]
            subnet, = query.options[-1:]
            require(source == '127.0.0.1' and question.name.to_text() == self.spec['name'] and
                    subnet.otype == dns.edns.ECS and subnet.address == step['address'] and
                    subnet.srclen == step['source'] and subnet.scopelen == 0,
                    'expired held-peer question or scope differs')
            shared.base.record_raw(self.args.output, 'held-query', query_hex=wire.hex(), source=source)
            self.pending.put_nowait(hashlib.sha256(wire).hexdigest())
            await self.release.wait()
        await super().receive(wire, source, send_wire, transport)


async def schedule(peer, args, process=None):
    spec, replies, retained = peer.spec, [], []
    authority = await shared.control(peer, args.family, spec['authority']['name'], 29999, authority=True)
    _, reference = parent()
    for index, step in enumerate(spec['steps']):
        peer.current = index
        wait_ms = 0
        if index:
            started = time.monotonic_ns()
            await asyncio.sleep(spec['wait_before_lookup_ms'] / 1000)
            wait_ms = (time.monotonic_ns() - started) // 1_000_000
            if process is not None:
                retained.append(await shared.base.snapshot(process, args.output))
        query = dns.message.make_query(spec['name'], A, payload=spec['udp_limit'], want_dnssec=args.position != 'legacy',
                                       options=[dns.edns.ECSOption(step['address'], step['source'])])
        query.id = spec['first_id'] + index
        if args.position == 'legacy':
            require(query.to_wire() == bytes.fromhex(reference['trial']['rows'][index]['query_hex']),
                    'expired original common query differs from parent')
        with ExitStack() as stack:
            client = shared.channel(stack, args.family, step['client_bind'])
            await asyncio.get_running_loop().sock_sendto(client, query.to_wire(), shared.listener(args.family))
            witness = None
            if index:
                held_hash = await asyncio.wait_for(peer.pending.get(), 5)
                started = time.monotonic_ns()
                try:
                    packet, source = await asyncio.wait_for(asyncio.get_running_loop().sock_recvfrom(client, 8192),
                                                           step['peer_delay_ms'] / 1000)
                except asyncio.TimeoutError:
                    elapsed = (time.monotonic_ns() - started) // 1_000_000
                else:
                    shared.base.record_raw(args.output, 'unexpected-early-client', response_hex=packet.hex(), source=source[0])
                    raise ValueError('outside client received an answer before the held peer was released')
                witness = dict(expiry_wait_ms=wait_ms, held_ms=elapsed, client_before_peer_release=False,
                               held_query_sha256=held_hash, peer_queries_before_release=len(peer.queries))
                shared.base.record_raw(args.output, 'held-observation', value=witness)
                peer.release.set()
            reply, wire = await shared.receive(client, query, args.family)
        await asyncio.sleep(spec['observation_ms'] / 1000)
        result = shared.reply_row(peer, args, step, query, reply, wire)
        if witness is not None:
            result['held'] = witness
        replies.append(result)
        if process is not None:
            retained.append(await shared.base.snapshot(process, args.output))
    require(peer.pending.empty(), 'expired held-peer queue contains an unexpected extra request')
    return authority, replies, retained


def native_settings(args, spec, anchor):
    command = shared.native_settings(args, spec, anchor)
    path = args.output / 'resolver.json'
    config = json.loads(path.read_bytes())
    config['limits'].update(stale_secs=spec['stale_window'], stale_wait_ms=spec['refresh_wait_ms'],
                            client_ms=spec['native_client_ms'], worker_ms=spec['native_worker_ms'])
    path.write_text(json.dumps(config))
    return command


class Expiry(shared.Live):
    load_spec = staticmethod(load_spec)
    workload = staticmethod(workload)
    source_paths = staticmethod(source_paths)
    profiles = staticmethod(profiles)
    runner_source = staticmethod(runner_source)
    generate = staticmethod(generate)
    native_settings = staticmethod(native_settings)
    schedule = staticmethod(schedule)
    Peer = Peer
    worker = Path(__file__).resolve()


if __name__ == '__main__':
    shared.main(Expiry)
