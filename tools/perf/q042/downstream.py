"""MI-031. Measure downstream reuse after a late success in an isolated ECS scope."""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import tempfile
import time

from referral import (channel, daemon, exchange, original, process, require, require_loopback, sha,
                      target, wire_packets)


def trial(actor, stock, upstream, ttl):
    """Release the replacement only once the downstream resolver has returned stale data."""
    spec, _ = original()
    packets = wire_packets(spec)
    fresh = wire_packets(dict(spec, old_address='192.0.2.9', prime_ttl=60))
    with ExitStack() as stack:
        peer = stack.enter_context(channel())
        if actor == 'technitium':
            folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            _, address = stack.enter_context(process(actor, upstream, folder, peer,
                os.environ['TDNS_STALE_PARENT_NETNS'], 'held-7' if ttl == 7 else 'referral'))
            client = stack.enter_context(channel())
            client.connect(address)
        else:
            view = dict(clients='127.0.0.0/8', default=dict(target(peer), ecs=True))
            client, address = stack.enter_context(daemon(peer, views=[view], binary=stock, stale_secs=20,
                stale_reply_ttl=ttl, stale_wait_ms=600, stale_retry_secs=10, worker_ms=1000))
        forwarding = dict(target(peer), address=f'{address[0]}:{address[1]}', ecs=True)
        leaf, _ = stack.enter_context(daemon(peer, binary=stock, views=[
            dict(clients='127.0.0.0/8', default=forwarding)]))
        prime = exchange(client, peer, spec, 20011, 100, packets['prime'])
        time.sleep(1.1)
        stale = exchange(leaf, peer, spec, 20012, 100, fresh['prime'], hold_until_reply=True)
        start = time.monotonic()
        replacement = exchange(client, peer, spec, 20013, 100, None)
        readings = []
        for delay in ([0, ttl - 1, ttl + 0.3] if ttl else [0]):
            time.sleep(max(0, start + delay - time.monotonic()))
            elapsed = round((time.monotonic() - start) * 1000)
            row = exchange(leaf, peer, spec, 20014 + len(readings), 100, None)
            readings.append(dict(elapsed_ms=elapsed, row=row))
    return dict(actor=actor, configured_ttl=ttl, prime=prime, stale=stale,
                replacement=replacement, readings=readings)


PROFILES = [('technitium', 7), ('stock', 7), ('stock', 30), ('technitium', 30), ('stock', 0)]


def validate(record):
    """Distinguish a stale hit downstream from an upstream failure to publish."""
    require(record['schema'] == 1 and type(record['namespace_inode']) is int
            and record['namespace_inode'] > 0 and type(record['pid']) is int and record['pid'] > 0,
            'missing isolated run identity')
    for sample, (actor, ttl) in zip(record['profiles'], PROFILES, strict=True):
        require(sample['actor'] == actor and type(sample['configured_ttl']) is int
                and sample['configured_ttl'] == ttl, 'wrong recovery profile')

        def check(row, peer, fresh, lifetime, stale=False):
            expected = dict(subnet=100, peer=peer, address='192.0.2.9' if fresh else '192.0.2.1',
                            ttl=lifetime, options=[['ecs', 24]] + ([['ede', 3]] if stale else []))
            require(json.dumps(row, sort_keys=True) == json.dumps(expected, sort_keys=True),
                    f'{actor} TTL {ttl} recovery differs: {row}')

        check(sample['prime'], 1, False, 1)
        check(sample['stale'], 1, False, ttl, stale=True)
        check(sample['replacement'], 0, True, 60)
        times = [100, (ttl - 1) * 1000, ttl * 1000 + 300] if ttl else [100]
        for i, (entry, expected) in enumerate(zip(sample['readings'], times, strict=True)):
            elapsed = entry['elapsed_ms']
            require(type(elapsed) is int and abs(elapsed - expected) <= 150, 'missed observation window')
            fresh = i == len(times) - 1
            check(entry['row'], 0, fresh, 60 - ttl if fresh else (ttl if i == 0 else 1))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('stock', type=Path)
    parser.add_argument('original', type=Path)
    args = parser.parse_args()
    require_loopback()
    stock = args.stock.resolve(strict=True)
    upstream = args.original.resolve(strict=True)
    paths = dict(stock=stock, original=upstream, managed=upstream.with_suffix('.dll'),
                 trial=Path(__file__), exchange=Path(__file__).with_name('referral.py'))
    digests = {name: sha(path) for name, path in paths.items()}
    profiles = [trial(actor, stock, upstream, ttl) for actor, ttl in PROFILES]
    require(digests == {name: sha(path) for name, path in paths.items()}, 'trial identity changed')
    record = dict(schema=1, pid=os.getpid(), namespace_inode=os.stat('/proc/self/ns/net').st_ino,
                  digests=digests, profiles=profiles)
    validate(record)
    print(json.dumps(record))
