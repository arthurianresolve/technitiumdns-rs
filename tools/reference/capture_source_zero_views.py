"""Capture two-view source-zero lifecycle using the qualified public-scope peer."""

import asyncio
from contextlib import ExitStack
import json
from pathlib import Path
import time

import dns.message

import capture_overlap_views as base
from capture_source_zero_routes import reply_row
from replay_resolver_service import require
from source_zero_views_case import load_spec, profiles, query_wire, runner_source, source_paths, workload


async def schedule(peer, args, process=None):
    spec, replies, retained = peer.spec, [], []
    expiry_start = None
    if process is not None:
        identity, = [json.loads(line)['value'] for line in (args.output / 'raw.jsonl').read_text().splitlines()
                     if json.loads(line)['event'] == 'identity']
        require(identity['serveStale'] is False, 'original source-zero view did not disable stale serving')
    authority = await base.shared.control(peer, args.family, spec['authority']['name'], 29999, authority=True)
    for index, step in enumerate(spec['steps']):
        if step.get('wait_expiry'):
            wait_start = time.monotonic_ns()
            await asyncio.sleep(max(0, expiry_start + spec['short_ttl'] + spec['expiry_margin_ms'] / 1000 - time.monotonic()))
            base.shared.base.record_raw(args.output, 'expiry-wait',
                since_prime_ms=(time.monotonic() - expiry_start) * 1000,
                wait_ms=(time.monotonic_ns() - wait_start) / 1_000_000,
                expired_view=spec['expired_view'], expired_class=spec['expired_class'])
        peer.current = index
        query = dns.message.from_wire(query_wire(spec, step, index))
        with ExitStack() as stack:
            client = base.shared.channel(stack, args.family, step['client_bind'])
            await asyncio.get_running_loop().sock_sendto(client, query.to_wire(), base.shared.listener(args.family))
            reply, wire = await base.shared.receive(client, query, args.family)
        if index < 4 and step['peer_ttl'] == spec['short_ttl']:
            expiry_start = time.monotonic()
        await asyncio.sleep(spec['observation_ms'] / 1000)
        result = reply_row(peer, args, step, query, reply, wire)
        result['peer_completed_exchanges'] = len(peer.queries)
        replies.append(result)
        if process is not None:
            retained.append(await base.shared.base.snapshot(process, args.output))
    return authority, replies, retained


def native_settings(args, spec, anchor):
    command = base.native_settings(args, spec, anchor)
    path = args.output / 'resolver.json'
    config = json.loads(path.read_bytes())
    config['limits']['stale_secs'] = 0
    path.write_text(json.dumps(config))
    return command


class SourceZeroViews(base.OverlapViews):
    load_spec = staticmethod(load_spec)
    profiles = staticmethod(profiles)
    workload = staticmethod(workload)
    source_paths = staticmethod(source_paths)
    runner_source = staticmethod(runner_source)
    schedule = staticmethod(schedule)
    native_settings = staticmethod(native_settings)
    worker = Path(__file__).resolve()


if __name__ == '__main__':
    base.shared.main(SourceZeroViews)
