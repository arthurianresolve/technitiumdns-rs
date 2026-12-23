"""Capture a covered client's expired narrow lookup while its broader refresh is held."""

import asyncio
from contextlib import ExitStack
import hashlib
from pathlib import Path
import time

import dns.edns
import dns.message
from dns.rdatatype import A

import capture_expired_short_source as outside
import capture_short_source_ecs as shared
from expired_inside_case import load_spec, parent, profiles, runner_source, source_paths, workload
from replay_resolver_service import require


class Peer(outside.Peer):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.arrivals = 0
        self.completed = asyncio.Event()

    async def receive(self, wire, source, send_wire, transport):
        self.arrivals += 1
        await super().receive(wire, source, send_wire, transport)
        expected = 2 if not self.args.validating else 9 if self.args.role == 'original' else 16
        if not self.fallback and self.current == 1 and len(self.queries) == expected:
            self.completed.set()


def observed_reply(peer, args, step, query, reply, wire):
    result = shared.reply_row(peer, args, step, query, reply, wire)
    result.update(peer_queries=peer.arrivals, peer_completed_exchanges=len(peer.queries))
    return result


async def schedule(peer, args, process=None):
    if args.position == 'legacy':
        return await outside.schedule(peer, args, process)
    spec, replies, retained = peer.spec, [], []
    authority = await shared.control(peer, args.family, spec['authority']['name'], 29999, authority=True)
    for index, step in enumerate(spec['steps']):
        peer.current = index
        wait_ms = 0
        if index == 1:
            started = time.monotonic_ns()
            await asyncio.sleep(spec['wait_before_lookup_ms'] / 1000)
            wait_ms = (time.monotonic_ns() - started) // 1_000_000
            if process is not None:
                retained.append(await shared.base.snapshot(process, args.output))
        query = dns.message.make_query(spec['name'], A, payload=spec['udp_limit'], want_dnssec=True,
                                       options=[dns.edns.ECSOption(step['address'], step['source'])])
        query.id = spec['first_id'] + index
        with ExitStack() as stack:
            client = shared.channel(stack, args.family, step['client_bind'])
            await asyncio.get_running_loop().sock_sendto(client, query.to_wire(), shared.listener(args.family))
            if index != 1:
                reply, wire = await shared.receive(client, query, args.family)
                await asyncio.sleep(spec['observation_ms'] / 1000)
                result = observed_reply(peer, args, step, query, reply, wire)
            else:
                held_hash = await asyncio.wait_for(peer.pending.get(), 5)
                started = time.monotonic_ns()
                early_result, reply_ms = None, None
                try:
                    wire, source = await asyncio.wait_for(asyncio.get_running_loop().sock_recvfrom(client, 8192),
                                                         step['peer_delay_ms'] / 1000)
                except asyncio.TimeoutError:
                    pass
                else:
                    reply_ms = (time.monotonic_ns() - started) // 1_000_000
                    reply = dns.message.from_wire(wire)
                    require(source[:2] == shared.listener(args.family) and query.is_response(reply),
                            'expired inside-client early reply correlation differs')
                    early_result = observed_reply(peer, args, step, query, reply, wire)
                    await asyncio.sleep(max(0, (step['peer_delay_ms'] - reply_ms) / 1000))
                witness = dict(expiry_wait_ms=wait_ms, held_ms=(time.monotonic_ns() - started) // 1_000_000,
                               client_before_peer_release=early_result is not None, client_reply_ms=reply_ms,
                               held_query_sha256=held_hash, arrivals_before_release=peer.arrivals,
                               completed_before_release=len(peer.queries))
                shared.base.record_raw(args.output, 'inside-held-observation', value=witness)
                peer.release.set()
                if early_result is None:
                    reply, wire = await shared.receive(client, query, args.family)
                    result = observed_reply(peer, args, step, query, reply, wire)
                else:
                    result = early_result
                await asyncio.wait_for(peer.completed.wait(), 5)
                await asyncio.sleep(spec['settle_ms'] / 1000)
                try:
                    extra, source = await asyncio.wait_for(asyncio.get_running_loop().sock_recvfrom(client, 8192),
                                                           spec['observation_ms'] / 1000)
                except asyncio.TimeoutError:
                    pass
                else:
                    shared.base.record_raw(args.output, 'unexpected-duplicate-client', response_hex=extra.hex(), source=source[0])
                    raise ValueError('expired inside-client query received a duplicate reply after refresh')
                result['held'] = witness
        replies.append(result)
        if process is not None:
            retained.append(await shared.base.snapshot(process, args.output))
    require(peer.pending.empty() and peer.arrivals == len(peer.queries), 'expired inside-client pending work did not finish')
    return authority, replies, retained


class Inside(outside.Expiry):
    load_spec = staticmethod(load_spec)
    workload = staticmethod(workload)
    source_paths = staticmethod(source_paths)
    profiles = staticmethod(profiles)
    runner_source = staticmethod(runner_source)
    schedule = staticmethod(schedule)
    Peer = Peer
    worker = Path(__file__).resolve()


if __name__ == '__main__':
    shared.main(Inside)
