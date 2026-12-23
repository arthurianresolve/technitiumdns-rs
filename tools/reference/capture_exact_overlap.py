"""Capture exact/overlap query forms using the shared isolated route lifecycle."""

import asyncio
from contextlib import ExitStack
import hashlib
from pathlib import Path

import dns.edns
import dns.flags
import dns.message
import dns.rrset
from dns.rdatatype import A, DNSKEY, DS, to_text

import capture_short_source_ecs as shared
from exact_overlap_case import load_spec, profiles, query_wire, runner_source, source_paths, workload
from independent_dnssec import LEAF, chain, generate as generate_chain
from replay_resolver_service import require


def generate(spec, now):
    variants = {step['variant']: (step['peer_answer'], step['peer_ttl']) for step in spec['steps']}
    anchor, records = generate_chain(dict(name='lab.example.com', address=spec['steps'][0]['peer_answer']), now,
                                     scoped_leaves=[(label, *value) for label, value in variants.items()])
    require(all(chain(records[label], anchor, now) == 'secure' for label in variants),
            'exact/overlap independent fixture chain failed')
    leaves = {label: records[label][LEAF, A] for label in variants}
    return anchor, records['signed'], leaves | {'narrow': leaves[spec['steps'][0]['variant']]}


class Peer(shared.Peer):
    async def receive(self, wire, source, send_wire, transport):
        if self.fallback:
            return await super().receive(wire, source, send_wire, transport)
        query = dns.message.from_wire(wire)
        question, = query.question
        require(source == '127.0.0.1' and query.flags & dns.flags.RD, 'exact/overlap peer source or RD differs')
        subnets = [option for option in query.options if option.otype == dns.edns.ECS]
        reply = dns.message.make_response(query, recursion_available=True)
        options = []
        if question.rdtype == A:
            require(question.name.to_text() == self.spec['name'] and len(subnets) == 1,
                    'exact/overlap leaf name or upstream ECS differs')
            step = self.spec['steps'][self.current]
            if self.args.validating:
                reply.answer.extend(self.variants[step['variant']])
            else:
                reply.answer.append(dns.rrset.from_text(question.name, step['peer_ttl'], 'IN', 'A', step['peer_answer']))
            options = [dns.edns.ECSOption(subnets[0].address, subnets[0].srclen, step['peer_scope'])]
        else:
            require(not subnets and question.rdtype in (DNSKEY, DS), 'exact/overlap unexpected trust request')
            reply.answer.extend(self.common[question.name, question.rdtype])
        do = bool(query.ednsflags & dns.flags.DO)
        reply.use_edns(payload=1232, ednsflags=dns.flags.DO if do else 0, options=options)
        response = reply.to_wire()
        subnet = subnets[0] if subnets else None
        row = dict(name=question.name.to_text(), type=to_text(question.rdtype), source=source,
                   rd=True, cd=bool(query.flags & dns.flags.CD), do=do,
                   ecs=None if subnet is None else dict(address=subnet.address, source=subnet.srclen, scope=subnet.scopelen),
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


async def schedule(peer, args, process=None):
    spec, replies, retained = peer.spec, [], []
    authority = await shared.control(peer, args.family, spec['authority']['name'], 29999, authority=True)
    for index, step in enumerate(spec['steps']):
        peer.current = index
        query = dns.message.from_wire(query_wire(spec, step, index))
        with ExitStack() as stack:
            client = shared.channel(stack, args.family, step['client_bind'])
            await asyncio.get_running_loop().sock_sendto(client, query.to_wire(), shared.listener(args.family))
            reply, wire = await shared.receive(client, query, args.family)
        await asyncio.sleep(spec['observation_ms'] / 1000)
        replies.append(shared.reply_row(peer, args, step, query, reply, wire))
        if process is not None:
            retained.append(await shared.base.snapshot(process, args.output))
    return authority, replies, retained


class ExactOverlap(shared.Live):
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
    shared.main(ExactOverlap)
