"""Paired S15-IO-001 Linux netem and mixed-TTL cache trials in an isolated namespace."""
import argparse
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import platform
import select
import shutil
import subprocess
import tempfile
import time

from profile_doq_cache import certificates, doq_peer
from profile_forwarding_tls import percentile, read_ready, sha256
from socket_trial import ADDRESSES, batch, channel, daemon, target, usage, verify
from compare_policy_lists import require
from replay_native_stale_referral import require_isolated_namespace
from replay_resolver_service import hold, release, send


@contextmanager
def shape_quic(port, seed):
    tc = shutil.which('tc') or '/usr/sbin/tc'
    def command(*args):
        return subprocess.check_output([tc, *args], text=True)
    command('qdisc', 'add', 'dev', 'lo', 'root', 'handle', '1:', 'prio', 'bands', '3',
            'priomap', *(['0'] * 16))
    try:
        command('qdisc', 'add', 'dev', 'lo', 'parent', '1:3', 'handle', '30:',
                'netem', 'delay', '5ms', 'loss', '0.5%', 'seed', str(seed))
        for direction in ('sport', 'dport'):
            command('filter', 'add', 'dev', 'lo', 'parent', '1:', 'protocol', 'ip',
                    'prio', '1', 'u32', 'match', 'ip', 'protocol', '17', '0xff',
                    'match', 'ip', direction, str(port), '0xffff', 'flowid', '1:3')
        counts = {}
        yield counts
        queue, = [v for v in json.loads(command('-j', '-s', 'qdisc', 'show', 'dev', 'lo'))
                  if v['handle'] == '30:']
        counts.update(packets=queue['packets'], drops=queue['drops'])
        require(counts['packets'] > 0 and counts['drops'] > 0, 'loss was not observed')
    finally:
        command('qdisc', 'del', 'dev', 'lo', 'root')


def doq_trial(binary, folder, reuse, seed):
    with ExitStack() as stack:
        upstream = stack.enter_context(channel())
        config = folder / 'forwarding.json'
        flags, port = doq_peer(stack, upstream, binary, folder, config)
        if reuse:
            flags.append('--forwarder-doq-reuse')
        proc = stack.enter_context(daemon(binary, '--dns-listen', '127.0.0.1:0', *flags))
        listener = read_ready(proc)
        client = stack.enter_context(channel())
        client.connect(listener)
        latency = []
        before = usage(proc.pid)
        started = time.monotonic_ns()
        with shape_quic(port, seed) as counts:
            for first in range(1, 513, 8):
                row = batch(upstream, [client], first, ['cold'] * 8, 8)
                latency.extend(row['latency_us'])
        elapsed = time.monotonic_ns() - started
        after = usage(proc.pid)
        recovery = batch(upstream, [client], 513, ['cold'] * 8, 8)
        return dict(reuse=reuse, seed=seed, matched=len(latency), recovery=recovery['replies'],
                    qdisc=counts, elapsed_ns=elapsed, p50_us=percentile(latency, .5),
                    p99_us=percentile(latency, .99), max_us=max(latency),
                    cpu_ticks=after['cpu_ticks'] - before['cpu_ticks'], peak_kib=after['peak_kib'])


def memory_sample(status):
    """Keep VmRSS and VmHWM from the same /proc status read."""
    rss, hwm = status['rss_kib'], status['peak_kib']
    require(type(rss) is int and type(hwm) is int and 0 < rss <= hwm,
            'inconsistent cache memory sample')
    return dict(rss_kib=rss, hwm_kib=hwm)


def memory_summary(before, cycles, after):
    # The final VmHWM can be lower than an earlier reading on Linux.
    start, end = memory_sample(before), memory_sample(after)
    peak = max(start['hwm_kib'], end['hwm_kib'], max(row['hwm_kib'] for row in cycles))
    return dict(memory_before=start, memory_after=end, peak_kib=peak)


def cache_trial(binary, folder, cycles):
    with ExitStack() as stack:
        peer = stack.enter_context(channel())
        config = folder / 'resolver.json'
        config.write_text(json.dumps({'views': [{'clients': '127.0.0.1/32', 'default': target(peer)}],
                                      'limits': {'entries': 16}}))
        proc = stack.enter_context(daemon(binary, '--dns-listen', '127.0.0.1:0',
                                          '--resolver-config', config))
        client = stack.enter_context(channel())
        client.connect(read_ready(proc))
        before = usage(proc.pid)
        started = time.monotonic_ns()
        rows = []
        for cycle in range(cycles):
            first = cycle * 544 + 1
            replies = upstream = 0
            latency = []
            for offset in range(0, 512, 8):
                churn = batch(peer, [client], first + offset, ['cold'] * 8, 8)
                latency.extend(churn['latency_us'])
                replies += churn['replies']
                upstream += churn['upstream']
            hot = first + 512
            warmup = batch(peer, [client], hot, ['cold'], 1)
            short = batch(peer, [client], hot + 1, ['cold'] * 15, 15, peer_ttl=1)
            time.sleep(1.05)
            pressure = batch(peer, [client], hot + 16, ['cold'] * 15, 15)
            for phase in (warmup, short, pressure):
                replies += phase['replies']
                upstream += phase['upstream']
            name = f'n{hot}.forward.example.com'
            wire = send(client, name, (hot + 31) & 0xffff)
            ready, _, _ = select.select([peer, client], [], [], 2)
            require(bool(ready), 'hot read timed out')
            refetch = peer in ready
            if refetch:
                release(peer, hold(peer, name, dnssec_ok=True), ADDRESSES['cold'], 60)
            verify(client.recv(4096), wire, 'cold')
            require(not select.select([peer, client], [], [], .01)[0], 'late hot-read traffic')
            rows.append(dict(replies=replies + 1, peer_queries=upstream + int(refetch),
                             hot_peer_calls=int(refetch), churn_p99_us=percentile(latency, .99),
                             **memory_sample(usage(proc.pid))))
        after = usage(proc.pid)
        return dict(binary_sha256=sha256(binary), cycles=rows, matched=sum(row['replies'] for row in rows),
                    elapsed_ns=time.monotonic_ns() - started,
                    cpu_ticks=after['cpu_ticks'] - before['cpu_ticks'],
                    **memory_summary(before, rows, after))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('scenario', choices=['doq', 'cache'])
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('--cycles', type=int, default=64)
    args = parser.parse_args()
    require(1 <= args.cycles <= 65536, 'cache cycle count must be between 1 and 65536')
    require_isolated_namespace()
    baseline, candidate = args.baseline.resolve(), args.candidate.resolve()
    with tempfile.TemporaryDirectory() as work:
        folder = Path(work)
        if args.scenario == 'doq':
            certificates(folder)
        runs = []
        for index, enabled in enumerate((False, True, True, False)):
            if args.scenario == 'doq':
                result = doq_trial(candidate, folder, enabled, 712 + index // 2)
            else:
                result = cache_trial(candidate if enabled else baseline, folder, args.cycles)
                expected = 0 if enabled else 1
                require(all(row['hot_peer_calls'] == expected for row in result['cycles']),
                        'hot read produced unexpected upstream traffic')
            runs.append(result)
        print(json.dumps(dict(case='S15-IO-001', scenario=args.scenario,
                              baseline_sha256=sha256(baseline), candidate_sha256=sha256(candidate),
                              kernel=platform.release(), machine=platform.machine(),
                              clock_ticks_per_second=os.sysconf('SC_CLK_TCK'), runs=runs), indent=2))


if __name__ == '__main__':
    main()
