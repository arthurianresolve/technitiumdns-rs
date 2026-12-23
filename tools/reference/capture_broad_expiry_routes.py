"""Capture live narrow selection after broad expiry with stale service disabled."""

import asyncio
from contextlib import ExitStack
import json
from pathlib import Path
import time

import dns.edns
import dns.message
import dns.rrset
from dns.rdatatype import A

import capture_short_source_ecs as shared
from broad_expiry_routes_case import load_spec, profiles, runner_source, source_paths, workload
from independent_dnssec import LEAF, chain, generate as generate_chain
from replay_resolver_service import require


def generate(spec, now):
    variants = [('narrow', '192.0.2.24', spec['steps'][0]['peer_ttl']),
                ('broad', '192.0.2.16', spec['steps'][1]['peer_ttl']),
                ('global', '192.0.2.99', spec['steps'][2]['peer_ttl'])]
    anchor, records = generate_chain(dict(name='lab.example.com', address='192.0.2.24'), now, scoped_leaves=variants)
    require(all(chain(records[label], anchor, now) == 'secure' for label, _, _ in variants),
            'broad-expiry independent fixture verification failed')
    return anchor, records['signed'], {label: records[label][LEAF, A] for label, _, _ in variants}


class Peer(shared.Peer):
    def leaf_records(self, step, name):
        if self.args.position == 'legacy' or not self.args.validating:
            return (dns.rrset.from_text(name, step['peer_ttl'], 'IN', 'A', step['peer_answer']),)
        return self.variants['narrow' if self.current == 0 else 'broad' if self.current == 1 else 'global']


async def schedule(peer, args, process=None):
    spec, replies, retained = peer.spec, [], []
    authority = await shared.control(peer, args.family, spec['authority']['name'], 29999, authority=True)
    parent = json.loads((shared.ROOT / spec['parent_reference']).read_bytes())['trial']
    for index, step in enumerate(spec['steps']):
        peer.current = index
        wait_ms = None
        if index == 2:
            started = time.monotonic_ns()
            await asyncio.sleep(spec['wait_before_lookup_ms'] / 1000)
            ended = time.monotonic_ns()
            wait_ms = (ended - started) // 1_000_000
            shared.base.record_raw(args.output, 'expiry-wait', started_ns=started, ended_ns=ended, wait_ms=wait_ms)
            if process is not None:
                retained.append(await shared.base.snapshot(process, args.output))
        query = dns.message.make_query(spec['name'], A, payload=spec['udp_limit'], want_dnssec=args.position != 'legacy',
                                       options=[dns.edns.ECSOption(step['address'], step['source'])])
        query.id = spec['first_id'] + index
        if args.position == 'legacy':
            require(query.to_wire().hex() == parent['rows'][index]['query_hex'], 'broad-expiry common original query changed')
        with ExitStack() as stack:
            client = shared.channel(stack, args.family, step['client_bind'])
            await asyncio.get_running_loop().sock_sendto(client, query.to_wire(), shared.listener(args.family))
            reply, wire = await shared.receive(client, query, args.family)
        await asyncio.sleep(spec['observation_ms'] / 1000)
        result = shared.reply_row(peer, args, step, query, reply, wire)
        if wait_ms is not None:
            result['expiry_wait_ms'] = wait_ms
        replies.append(result)
        if process is not None:
            retained.append(await shared.base.snapshot(process, args.output))
    return authority, replies, retained


def native_settings(args, spec, anchor):
    command = shared.native_settings(args, spec, anchor)
    path = args.output / 'resolver.json'
    config = json.loads(path.read_bytes())
    config['limits']['stale_secs'] = spec['stale_secs']
    path.write_text(json.dumps(config))
    return command


class BroadExpiry(shared.Live):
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
    shared.main(BroadExpiry)
