"""Capture source-zero disclosure, coexistence and warm reads on native routes."""

from contextlib import ExitStack
import asyncio
import hashlib
import json
from pathlib import Path

import dns.edns
import dns.flags
import dns.message
import dns.rrset
from dns.rdatatype import A, DNSKEY, DS, RRSIG, to_text

import capture_short_source_ecs as shared
from independent_dnssec import LEAF, chain, generate as generate_chain
from replay_resolver_service import require
from source_zero_routes_case import load_spec, profiles, runner_source, source_paths, workload


def generate(spec, now):
    variants = [('zero', '192.0.2.10', spec['ttl']), ('global', '192.0.2.20', spec['ttl']),
                ('unexpected', '192.0.2.99', spec['ttl'])]
    anchor, records = generate_chain(dict(name='lab.example.com', address='192.0.2.10'), now, scoped_leaves=variants)
    require(all(chain(records[label], anchor, now) == 'secure' for label, _, _ in variants),
            'source-zero independent fixture verification failed')
    leaves = {label: records[label][LEAF, A] for label, _, _ in variants}
    return anchor, records['signed'], leaves | {'narrow': leaves['zero']}


class Peer(shared.Peer):
    async def receive(self, wire, source, send_wire, transport):
        if self.fallback:
            return await super().receive(wire, source, send_wire, transport)
        query = dns.message.from_wire(wire)
        question, = query.question
        require(source == '127.0.0.1' and query.flags & dns.flags.RD, 'source-zero peer source or RD differs')
        subnets = [option for option in query.options if option.otype == dns.edns.ECS]
        require(len(subnets) <= 1, 'source-zero peer received duplicate ECS')
        reply = dns.message.make_response(query, recursion_available=True)
        options = []
        if question.rdtype == A:
            require(question.name.to_text() == self.spec['name'], 'source-zero peer question differs')
            step = self.spec['steps'][self.current]
            if self.args.position == 'legacy' or not self.args.validating:
                reply.answer.append(dns.rrset.from_text(question.name, self.spec['ttl'], 'IN', 'A', step['peer_answer']))
            else:
                label = 'zero' if self.current == 0 else 'global' if self.current == 1 else 'unexpected'
                reply.answer.extend(self.variants[label])
            if self.current < 2:
                options = [dns.edns.ECSOption(step['address'], step['source'], step['peer_scope'])]
        else:
            require(question.rdtype in (DNSKEY, DS) and not subnets, 'source-zero unexpected trust query or ECS leak')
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


def reply_row(peer, args, step, query, reply, wire):
    require(reply.rcode() == 0 and not reply.authority and not reply.additional, 'source-zero client response differs')
    options = [option for option in reply.options if option.otype == dns.edns.ECS]
    require(len(options) <= 1 and len(options) == len(reply.options), 'source-zero client diagnostic or repeated ECS differs')
    answers = []
    for rrset in reply.answer:
        require(len(rrset) == 1 and rrset.name.to_text() == peer.spec['name'], 'source-zero answer owner or count differs')
        row = dict(name=rrset.name.to_text(), type=to_text(rrset.rdtype), ttl=rrset.ttl)
        if rrset.rdtype == A:
            row['address'] = rrset[0].address
        else:
            require(rrset.rdtype == RRSIG, 'source-zero unexpected answer type')
            data, = [value for value in reply.answer if value.rdtype == rrset[0].type_covered]
            require(shared.signature_valid((data, rrset), peer.common), 'source-zero client signature failed independent verification')
            row.update(covered=to_text(rrset[0].type_covered), algorithm=rrset[0].algorithm, independently_valid=True)
        answers.append(row)
    shared.base.record_raw(peer.args.output, 'client-exchange', phase=step['id'], source=step['client_bind'],
                           query_hex=query.to_wire().hex(), response_hex=wire.hex())
    subnet = options[0] if options else None
    return dict(phase=step['id'], id=query.id, source=step['client_bind'], rcode=reply.rcode(),
                ad=bool(reply.flags & dns.flags.AD), cd=bool(reply.flags & dns.flags.CD), do=bool(reply.ednsflags & dns.flags.DO),
                answers=answers, ecs=None if subnet is None else dict(address=subnet.address, source=subnet.srclen, scope=subnet.scopelen),
                peer_queries=len(peer.queries), query_sha256=hashlib.sha256(query.to_wire()).hexdigest(),
                reply_sha256=hashlib.sha256(wire).hexdigest())


async def schedule(peer, args, process=None):
    spec, replies, retained = peer.spec, [], []
    authority = await shared.control(peer, args.family, spec['authority']['name'], 29999, authority=True)
    parent = json.loads((shared.ROOT / spec['parent_reference']).read_bytes())['trials'][0]
    for index, step in enumerate(spec['steps']):
        peer.current = index
        query = dns.message.make_query(spec['name'], A, payload=spec['udp_limit'], want_dnssec=args.position != 'legacy',
                                       options=[dns.edns.ECSOption(step['address'], step['source'])])
        query.id = spec['first_id'] + index
        if args.position == 'legacy':
            require(query.to_wire().hex() == parent['client_queries'][index], 'source-zero legacy input differs from parent')
        with ExitStack() as stack:
            client = shared.channel(stack, args.family, step['client_bind'])
            await asyncio.get_running_loop().sock_sendto(client, query.to_wire(), shared.listener(args.family))
            reply, wire = await shared.receive(client, query, args.family)
        await asyncio.sleep(spec['observation_ms'] / 1000)
        replies.append(reply_row(peer, args, step, query, reply, wire))
        if process is not None:
            retained.append(await shared.base.snapshot(process, args.output))
    return authority, replies, retained


class SourceZero(shared.Live):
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
    shared.main(SourceZero)
