"""One collector for source inference, capped echoes and every supported native route."""

import asyncio
from contextlib import ExitStack
import hashlib
import ipaddress
import json
from pathlib import Path
import socket

import dns.edns
import dns.flags
import dns.message
import dns.rrset
from dns.rdatatype import A, DNSKEY, DS, RRSIG, to_text

import capture_short_source_ecs as shared
from independent_dnssec import LEAF, chain, generate as generate_chain
from replay_resolver_service import require
from special_source_cap_case import load_spec, profiles, runner_source, source_paths, workload


def generate(spec, now):
    variants = [('left', spec['address_left'], spec['ttl']), ('right', spec['address_right'], spec['ttl'])]
    anchor, records = generate_chain(dict(name='lab.example.com', address=spec['address_left']), now, scoped_leaves=variants)
    require(all(chain(records[label], anchor, now) == 'secure' for label, _, _ in variants), 'source/cap independent fixture failed')
    leaves = {label: records[label][LEAF, A] for label, _, _ in variants}
    return anchor, records['signed'], leaves | {'narrow': leaves['left']}


class Peer(shared.Peer):
    async def receive(self, wire, source, send_wire, transport):
        if self.fallback:
            return await super().receive(wire, source, send_wire, transport)
        query = dns.message.from_wire(wire);question, = query.question
        require(source == '127.0.0.1' and query.flags & dns.flags.RD, 'source/cap upstream source or RD differs')
        subnets = [option for option in query.options if option.otype == dns.edns.ECS]
        require(len(subnets) <= 1, 'source/cap duplicate peer ECS')
        reply = dns.message.make_response(query, recursion_available=True)
        options = []
        if question.rdtype == A:
            require(question.name.to_text() == self.spec['name'], 'source/cap unexpected leaf')
            prefix = None if not subnets else str(ipaddress.ip_network((subnets[0].address, subnets[0].srclen), strict=False))
            require(prefix is None or prefix in self.spec['prefixes'], 'source/cap unexpected disclosed prefix')
            right_prefix = str(ipaddress.ip_network((self.spec['right'], self.spec['maximum']), strict=False))
            label = 'right' if self.spec['mode'] == 'inferred' and prefix == right_prefix else 'left'
            if self.args.position == 'legacy' or not self.args.validating:
                reply.answer.append(dns.rrset.from_text(question.name, self.spec['ttl'], 'IN', 'A', self.spec['address_' + label]))
            else:
                reply.answer.extend(self.variants[label])
            if subnets:
                subnet = subnets[0]
                options = [dns.edns.ECSOption(subnet.address, subnet.srclen,
                           self.spec.get('peer_scope', subnet.srclen))]
        else:
            require(not subnets and question.rdtype in (DNSKEY, DS), 'source/cap trust query disclosed ECS or changed type')
            reply.answer.extend(self.common[question.name, question.rdtype])
        do = bool(query.ednsflags & dns.flags.DO)
        reply.use_edns(payload=1232, ednsflags=dns.flags.DO if do else 0, options=options)
        response = reply.to_wire()
        row = dict(name=question.name.to_text(), type=to_text(question.rdtype), source=source, rd=True,
                   cd=bool(query.flags & dns.flags.CD), do=do,
                   ecs=None if not subnets else dict(address=subnets[0].address, source=subnets[0].srclen, scope=subnets[0].scopelen),
                   options=[dict(code=int(option.otype), data=option.to_wire().hex()) for option in query.options],
                   query_sha256=hashlib.sha256(wire).hexdigest(), reply_sha256=hashlib.sha256(response).hexdigest())
        self.queries.append(row)
        connection = None if transport == 'udp' else shared.encrypted.CONNECTION.get()
        shared.base.record_raw(self.args.output, 'peer-exchange', connection=connection, query_hex=wire.hex(), response_hex=response.hex())
        if connection is not None:
            self.connections[connection]['requests'] += 1
            self.exchanges.append(dict(connection=connection, transport='tcp' if self.args.transport == 'tcp' else transport,
                                       query_sha256=row['query_sha256'], reply_sha256=row['reply_sha256']))
        await send_wire(response)


def channel(stack, family, address):
    client = stack.enter_context(socket.socket(socket.AF_INET if family == 4 else socket.AF_INET6, socket.SOCK_DGRAM))
    scope = socket.if_nametoindex('lo') if family == 6 and ipaddress.ip_address(address).is_link_local else 0
    client.bind((address, 0, 0, scope) if scope else (address, 0));client.setblocking(False)
    return client


def reply_row(peer, args, step, query, reply, wire):
    require(reply.rcode() == 0 and not reply.authority and not reply.additional, 'source/cap client shape differs')
    subnets = [option for option in reply.options if option.otype == dns.edns.ECS]
    require(len(subnets) <= 1 and len(subnets) == len(reply.options), 'source/cap client diagnostics or ECS multiplicity differs')
    answers = []
    for rrset in reply.answer:
        require(len(rrset) == 1 and rrset.name.to_text() == peer.spec['name'], 'source/cap client RRset multiplicity or owner differs')
        result = dict(name=rrset.name.to_text(), type=to_text(rrset.rdtype), ttl=rrset.ttl)
        if rrset.rdtype == A:
            result['address'] = rrset[0].address
        else:
            require(rrset.rdtype == RRSIG, 'source/cap unexpected answer type')
            data, = [value for value in reply.answer if value.rdtype == rrset[0].type_covered]
            require(shared.signature_valid((data, rrset), peer.common), 'source/cap client signature failed independent verification')
            result.update(covered=to_text(rrset[0].type_covered), algorithm=rrset[0].algorithm, independently_valid=True)
        answers.append(result)
    shared.base.record_raw(peer.args.output, 'client-exchange', phase=step['id'], source=step['client_bind'],
                           query_hex=query.to_wire().hex(), response_hex=wire.hex())
    subnet = subnets[0] if subnets else None
    return dict(phase=step['id'], id=query.id, source=step['client_bind'], rcode=reply.rcode(),
                ad=bool(reply.flags & dns.flags.AD), cd=bool(reply.flags & dns.flags.CD), do=bool(reply.ednsflags & dns.flags.DO),
                answers=answers, ecs=None if subnet is None else dict(address=subnet.address, source=subnet.srclen, scope=subnet.scopelen),
                peer_queries=len(peer.queries), query_sha256=hashlib.sha256(query.to_wire()).hexdigest(),
                reply_sha256=hashlib.sha256(wire).hexdigest())


async def schedule(peer, args, process=None):
    replies, retained = [], []
    authority = await shared.control(peer, args.family, peer.spec['authority']['name'], 29999, authority=True)
    for index, step in enumerate(peer.spec['steps']):
        peer.current = index
        options = [] if step['client_ecs'] is None else [dns.edns.ECSOption(step['client_ecs']['address'], step['client_ecs']['source'])]
        query = dns.message.make_query(peer.spec['name'], A, payload=peer.spec['udp_limit'], want_dnssec=args.position != 'legacy', options=options)
        query.id = peer.spec['first_id'] + index
        with ExitStack() as stack:
            client = channel(stack, args.family, step['client_bind'])
            await asyncio.get_running_loop().sock_sendto(client, query.to_wire(), shared.listener(args.family))
            reply, wire = await shared.receive(client, query, args.family)
        await asyncio.sleep(peer.spec['observation_ms'] / 1000)
        replies.append(reply_row(peer, args, step, query, reply, wire))
        if process is not None:
            retained.append(await shared.base.snapshot(process, args.output))
    return authority, replies, retained


class SourcesAndCaps(shared.Live):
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
    shared.main(SourcesAndCaps)
