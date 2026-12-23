"""Measure whole-daemon heap allocations separately from S15 latency trials."""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import select
import subprocess
import tempfile

from profile_doq_cache import certificates, doq_peer
from profile_forwarding_tls import read_ready, sha256
from socket_trial import batch, channel, target, verify
from compare_policy_lists import require
from replay_native_stale_referral import require_isolated_namespace
from replay_resolver_service import send


def trial(binary, peer_binary, scenario, work, root):
    with ExitStack() as stack:
        upstream = stack.enter_context(channel())
        config = root / 'route.json'
        if scenario.startswith('doq'):
            flags, _ = doq_peer(stack, upstream, peer_binary, root, config)
            if scenario == 'doq-reuse':
                flags.append('--forwarder-doq-reuse')
        else:
            config.write_text(json.dumps({'views': [{'clients': '127.0.0.1/32', 'default': target(upstream)}],
                                          'limits': {'entries': 16}}))
            flags = ['--resolver-config', config]
        # The glibc observer is loaded into the measured daemon only.
        log = root / 'allocator.stderr'
        env = dict(os.environ, LD_PRELOAD='libmemusage.so', MEMUSAGE_NO_TIMER='1', LC_ALL='C')
        args = [str(binary), '--admin-listen', '127.0.0.1:0', '--dns-listen', '127.0.0.1:0', *map(str, flags)]
        with log.open('wb') as stderr, subprocess.Popen(args, stdout=subprocess.PIPE,
                                                       stderr=stderr, env=env) as proc:
            try:
                listener = read_ready(proc)
                client = stack.enter_context(channel())
                client.connect(listener)
                # All processes prime in exactly the same order. Only the subsequent workload differs.
                for i in range(1, 17):
                    batch(upstream, [client], i, ['cold'], 1)
                replies = peers = 0
                for i in range(17, 17 + (0 if work == 'primed' else 32)):
                    if work == 'warm':
                        wire = send(client, 'n16.forward.example.com', i)
                        ready, _, _ = select.select([upstream, client], [], [], 4)
                        require(ready == [client], 'warm peer work or missing cache reply')
                        verify(client.recv(4096), wire, 'warm')
                        replies += 1
                    else:
                        row = batch(upstream, [client], i, ['cold'], 1)
                        replies += row['replies']
                        peers += row['upstream']
                require(not select.select([upstream, client], [], [], .05)[0], 'late diagnostic work')
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    raise
            require(proc.returncode == 0, 'instrumented daemon did not exit cleanly')
        summary = re.sub(r'\x1b\[[0-9;]*m', '', log.read_text())
        heap = re.search(r'heap total:\s*(\d+),', summary)
        counters = re.findall(r'^\s*(malloc|calloc|realloc)\|\s*(\d+)\s+(\d+)\s+(\d+)',
                              summary, flags=re.MULTILINE)
        require(heap and {c[0] for c in counters} == {'malloc', 'calloc', 'realloc'}
                and all(int(c[3]) == 0 for c in counters)
                and sum(int(c[2]) for c in counters) == int(heap[1]), 'incomplete glibc heap summary')
        return dict(scenario=scenario, work=work, replies=replies, upstream=peers,
                    allocated_bytes=int(heap[1]), allocation_calls=sum(int(c[1]) for c in counters))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    args = parser.parse_args()
    require_isolated_namespace()
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    baseline, candidate = args.baseline.resolve(), args.candidate.resolve()
    rows = []
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        certificates(root)
        for phases in (('primed', 'warm', 'cold'), ('cold', 'warm', 'primed')):
            for scenario in ('fifo', 'expiry', 'doq-default', 'doq-reuse'):
                binary = baseline if scenario == 'fifo' else candidate
                rows.extend(trial(binary, candidate, scenario, phase, root) for phase in phases)
    print(json.dumps(dict(case='S15-IO-001', baseline_sha256=sha256(baseline),
                          candidate_sha256=sha256(candidate),
                          observer='libmemusage.so', libc=os.confstr('CS_GNU_LIBC_VERSION'),
                          runs=rows), indent=2))


if __name__ == '__main__':
    main()
