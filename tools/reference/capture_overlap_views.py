"""Capture actual group/view overlap with explicit IPv4/IPv6 upstream sockets."""

import asyncio
from contextlib import ExitStack
import hashlib
import ipaddress
import json
from pathlib import Path

import dns.edns
import dns.flags
import dns.message
import dns.rrset
from dns.rdatatype import A, DNSKEY, DS, to_text

import capture_short_source_ecs as shared
import capture_short_source_views as views
from independent_dnssec import LEAF, chain, generate as generate_chain
from overlap_views_case import load_spec, profiles, query_wire, runner_source, source_paths, workload
from replay_resolver_service import require


def generate(spec, now):
    variants = {s['variant']: (s['peer_answer'], s['peer_ttl']) for s in spec['steps']}
    anchor, records = generate_chain(dict(name='lab.example.com', address=spec['steps'][0]['peer_answer']), now,
                                     scoped_leaves=[(label, *value) for label, value in variants.items()])
    leaves = {label: records[label][LEAF, A] for label in variants}
    require(all(chain(records[label], anchor, now) == 'secure' and leaves[label][0][0].address == value[0]
                and leaves[label][0].ttl == value[1] for label, value in variants.items()), 'overlap-view independent leaf or chain differs')
    return anchor, records['signed'], leaves | {'narrow': leaves[spec['steps'][0]['variant']]}


def endpoint(address, port=8854):
    return f'[{address}]:{port}' if ipaddress.ip_address(address).version == 6 else f'{address}:{port}'


def native_settings(args, spec, anchor):
    command = views.native_settings(args, spec, anchor)
    path = args.output / 'resolver.json'
    config = json.loads(path.read_bytes())
    def replace(value):
        if isinstance(value, dict):
            if value.get('address') == '127.0.0.11:8854':
                value['address'] = endpoint(spec['upstream']['primary'], spec['upstream'].get('primary_port', 8854))
                if spec['upstream_family'] == 6:
                    value['source'] = '::1'
            elif value.get('address') == '127.0.0.12:8854':
                value['address'] = endpoint(spec['upstream']['fallback'], spec['upstream'].get('fallback_port', 8854))
                if spec['upstream_family'] == 6:
                    value['source'] = '::1'
            for child in value.values(): replace(child)
        elif isinstance(value, list):
            for child in value: replace(child)
    replace(config)
    path.write_text(json.dumps(config))
    return command


async def native_controls(fallback, args, spec):
    controls = []
    if args.position == 'default':
        return controls
    for view, client in enumerate(spec['view_clients']):
        names = [spec['fallback']['name']] + ([spec['fallback']['rule_name']] if args.position == 'native' else [])
        for index, name in enumerate(names):
            controls.append(await shared.control(fallback, args.family, name, 33990 + view * 2 + index, source=client))
    return controls


class Peer(shared.Peer):
    async def receive(self, wire, source, send_wire, transport):
        query = dns.message.from_wire(wire)
        question, = query.question
        address = ipaddress.ip_address(source)
        require(address.version == self.spec['upstream_family'] and
                (address.version == 4 or address.ipv4_mapped is None), 'overlap-view peer socket family differs')
        subnets = [o for o in query.options if o.otype == dns.edns.ECS]
        require(len(subnets) <= 1, 'overlap-view duplicate upstream ECS')
        reply = dns.message.make_response(query, recursion_available=True)
        options = []
        if self.fallback:
            require(question.name.to_text() in (self.spec['fallback']['name'], self.spec['fallback']['rule_name']) and
                    question.rdtype == A and not query.options, 'overlap-view fallback received workload data')
            reply.answer.append(dns.rrset.from_text(question.name, 0, 'IN', 'A', self.spec['fallback']['address']))
        elif question.rdtype == A:
            require(question.name.to_text() == self.spec['name'], 'overlap-view leaf owner differs')
            step = self.spec['steps'][self.current]
            if self.args.validating:
                reply.answer.extend(self.variants[step['variant']])
            else:
                reply.answer.append(dns.rrset.from_text(question.name, step['peer_ttl'], 'IN', 'A', step['peer_answer']))
            if subnets:
                options = [dns.edns.ECSOption(subnets[0].address, subnets[0].srclen, step['peer_scope'])]
        else:
            require(not subnets and question.rdtype in (DNSKEY, DS), 'overlap-view trust query differs')
            reply.answer.extend(self.common[question.name, question.rdtype])
        do = bool(query.ednsflags & dns.flags.DO)
        reply.use_edns(payload=1232, ednsflags=dns.flags.DO if do else 0, options=options)
        response = reply.to_wire()
        row = dict(name=question.name.to_text(), type=to_text(question.rdtype), source=source, rd=bool(query.flags & dns.flags.RD),
                   cd=bool(query.flags & dns.flags.CD), do=do,
                   ecs=None if not subnets else dict(address=subnets[0].address, source=subnets[0].srclen, scope=subnets[0].scopelen),
                   options=[dict(code=int(o.otype), data=o.to_wire().hex()) for o in query.options],
                   query_sha256=hashlib.sha256(wire).hexdigest(), reply_sha256=hashlib.sha256(response).hexdigest())
        self.queries.append(row)
        connection = None if transport == 'udp' else shared.encrypted.CONNECTION.get()
        shared.base.record_raw(self.args.output, 'fallback-exchange' if self.fallback else 'peer-exchange',
                               connection=connection, source=source, query_hex=wire.hex(), response_hex=response.hex())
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
        result = shared.reply_row(peer, args, step, query, reply, wire)
        result['peer_completed_exchanges'] = len(peer.queries)
        replies.append(result)
        if process is not None:
            retained.append(await shared.base.snapshot(process, args.output))
    return authority, replies, retained


class OverlapViews(shared.Live):
    load_spec = staticmethod(load_spec)
    workload = staticmethod(workload)
    source_paths = staticmethod(source_paths)
    profiles = staticmethod(profiles)
    runner_source = staticmethod(runner_source)
    generate = staticmethod(generate)
    original_settings = staticmethod(views.original_settings)
    native_settings = staticmethod(native_settings)
    native_controls = staticmethod(native_controls)
    schedule = staticmethod(schedule)
    Peer = Peer
    worker = Path(__file__).resolve()


if __name__ == '__main__':
    shared.main(OverlapViews)
