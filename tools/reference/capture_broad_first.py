"""Hold both cold replies, then witness broad-before-narrow publication."""

import asyncio
from contextlib import ExitStack
import hashlib
from pathlib import Path

import dns.edns
import dns.message
from dns.rdatatype import A

import capture_short_source_ecs as shared
from broad_first_case import load_spec, profiles, query_wire, runner_source, source_paths, workload
from capture_exact_overlap import Peer as AnswerPeer
from independent_dnssec import LEAF, chain, generate as generate_chain
from replay_resolver_service import require


def generate(spec, now):
    variants = {step['variant']: (step['peer_answer'], step['peer_ttl']) for step in spec['steps']}
    anchor, records = generate_chain(dict(name='lab.example.com', address=spec['steps'][0]['peer_answer']), now,
                                     scoped_leaves=[(label, *value) for label, value in variants.items()])
    leaves = {label: records[label][LEAF, A] for label in variants}
    require(all(chain(records[label], anchor, now) == 'secure' and
                leaves[label][0][0].address == value[0] and leaves[label][0].ttl == value[1]
                for label, value in variants.items()), 'broad-first independent fixture leaf or chain differs')
    return anchor, records['signed'], leaves


class Peer(AnswerPeer):
    def __init__(self, spec, args, common, variants, *, fallback=False):
        super().__init__(spec, args, common, variants, fallback=fallback)
        self.ready = [asyncio.Event(), asyncio.Event()]
        self.release = [asyncio.Event(), asyncio.Event()]
        self.arrivals = 0

    async def receive(self, wire, source, send_wire, transport):
        if self.fallback:
            return await super().receive(wire, source, send_wire, transport)
        self.arrivals += 1
        shared.base.record_raw(self.args.output, 'upstream-arrival', query_hex=wire.hex(), source=source,
                               connection=None if transport == 'udp' else shared.encrypted.CONNECTION.get())
        query = dns.message.from_wire(wire)
        if query.question[0].rdtype != A:
            return await super().receive(wire, source, send_wire, transport)
        subnet, = [o for o in query.options if o.otype == dns.edns.ECS]
        index, = [i for i, s in enumerate(self.spec['steps'][:2])
                  if subnet.address == s['address'] and subnet.srclen == s['source']]
        require(not self.ready[index].is_set(), 'broad-first repeated an already held leaf')
        shared.base.record_raw(self.args.output, 'held-leaf', index=index, query_sha256=hashlib.sha256(wire).hexdigest())
        self.ready[index].set()

        async def answer_when_released():
            try:
                await self.release[index].wait()
                self.current = index
                await super(Peer, self).receive(wire, source, send_wire, transport)
            except Exception as error:
                self.errors.append(repr(error))

        # Return to the stream reader while held. This permits two TCP frames
        # or HTTP/2 streams on one connection without blocking their admission.
        task = asyncio.create_task(answer_when_released())
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)


def reply_row(peer, args, step, query, reply, wire):
    result = shared.reply_row(peer, args, step, query, reply, wire)
    result['peer_arrivals'] = peer.arrivals
    return result


async def schedule(peer, args, process=None):
    spec, replies, retained = peer.spec, [], []
    authority = await shared.control(peer, args.family, spec['authority']['name'], 29999, authority=True)
    queries = [dns.message.from_wire(query_wire(spec, step, i)) for i, step in enumerate(spec['steps'])]
    with ExitStack() as stack:
        client = shared.channel(stack, args.family, spec['steps'][0]['client_bind'])
        for index in (0, 1):
            shared.base.record_raw(args.output, 'client-send', index=index, query_hex=queries[index].to_wire().hex())
            await asyncio.get_running_loop().sock_sendto(client, queries[index].to_wire(), shared.listener(args.family))
            await asyncio.wait_for(peer.ready[index].wait(), spec['held_timeout_ms'] / 1000)
        for index in range(len(queries)):
            if index < 2:
                shared.base.record_raw(args.output, 'release-leaf', index=index)
                peer.release[index].set()
            else:
                shared.base.record_raw(args.output, 'client-send', index=index, query_hex=queries[index].to_wire().hex())
                await asyncio.get_running_loop().sock_sendto(client, queries[index].to_wire(), shared.listener(args.family))
            reply, wire = await shared.receive(client, queries[index], args.family)
            await asyncio.sleep(spec['observation_ms'] / 1000)
            replies.append(reply_row(peer, args, spec['steps'][index], queries[index], reply, wire))
            if process is not None:
                retained.append(await shared.base.snapshot(process, args.output))
    return authority, replies, retained


class BroadFirst(shared.Live):
    load_spec = staticmethod(load_spec)
    workload = staticmethod(workload)
    source_paths = staticmethod(source_paths)
    profiles = staticmethod(profiles)
    runner_source = staticmethod(runner_source)
    generate = staticmethod(generate)
    schedule = staticmethod(schedule)
    Peer = Peer
    worker = Path(__file__).resolve()


if __name__ == '__main__':
    shared.main(BroadFirst)
