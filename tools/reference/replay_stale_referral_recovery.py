"""S05-STALE-002: check both deadlines following an NS-only refresh."""

import json
from pathlib import Path
import struct
import sys
import time

from compare_policy_lists import require
from replay_native_stale_referral import (
    channel, daemon, original, receive, receive_peer, release_original_peer,
    require_isolated_namespace, send, wire_packets,
)
from observe_stale_referral_cache import snapshots, verify_rows
from replay_resolver_service import quiet


def trial(spec, stale_window, wait):
    name = spec['name']
    new_address = '192.0.2.9'
    replacement = wire_packets(dict(spec, old_address=new_address, prime_ttl=60))
    phases = []
    processes = []
    with channel() as peer, daemon(
        peer, processes=processes, client_ms=spec['client_timeout_ms'],
        worker_ms=spec['forwarder_timeout_ms'], stale_secs=stale_window,
        stale_wait_ms=spec['refresh_wait_ms'], stale_retry_secs=spec['expiry_reset_ttl'],
    ) as (client, _):
        def query(phase, expected_address, stale):
            ident = spec['first_id'] + len(phases)
            started = time.monotonic()
            packet = send(client, name, ident)
            if phase in ('prime', 'referral'):
                release_original_peer(peer, receive_peer(peer, spec), spec, phase)
            elif phase == 'recovery':
                request, source = receive_peer(peer, spec)
                peer.sendto(replacement['prime'](struct.unpack_from('!H', request)[0]), source)
            reply, _, _ = receive(client, packet, spec, ident, started)
            expected_ede = [{'code': 3, 'text': name + ' A IN'}] if stale else []
            require(reply['flags'] == 0x8180 and reply['answer_count'] == 1
                    and reply['authority_count'] == 0 and reply['address'] == expected_address
                    and reply['ede'] == expected_ede, f'{phase} reply differs: {reply}')
            if stale:
                require(1 <= reply['ttl'] <= spec['expiry_reset_ttl'], 'retry TTL differs')
            elif phase == 'prime':
                require(reply['ttl'] == spec['prime_ttl'], 'prime TTL differs')
            else:
                require(59 <= reply['ttl'] <= 60, 'replacement TTL differs')
            quiet(peer)
            phases.append({'phase': phase, 'reply': reply})

        query('prime', spec['old_address'], False)
        time.sleep(spec['prime_ttl'] + 0.1)
        query('referral', spec['old_address'], True)
        query('backoff', spec['old_address'], True)
        time.sleep(wait + 0.2)
        query('recovery', new_address, False)
        query('warm', new_address, False)
    return dict(case=spec['case'], pid=processes[0].pid, stale_secs=stale_window,
                retry_secs=spec['expiry_reset_ttl'], phases=phases)


def check_observer(replies, log):
    trials = [json.loads(line) for line in Path(replies).read_text().splitlines()]
    spec, _ = original()
    require([row['stale_secs'] for row in trials] == [spec['stale_window'], 3]
            and len({row['pid'] for row in trials}) == 2, 'missing recovery trial')
    observed = snapshots(log)
    require(len(observed) == 6, 'expected three publications per trial')
    for trial in trials:
        rows = [row for row in observed if row['pid'] == trial['pid']]
        require(len(rows) == 3, 'missing or unexpected recovery publication')
        verify_rows(rows[:2])
        fresh = rows[2]
        require(fresh['entry_count'] == fresh['order'] == len(fresh['entries']) == 1
                and fresh['failure_count'] == fresh['flight_count'] == 0,
                'recovery left extra entries, failures or flights')
        entry = fresh['entries'][0]
        require(entry['fresh'] is True and entry['eligible'] is True and entry['ttl'] == 60
                and entry['retry_set'] is False and entry['retry_active'] is False
                and entry['charge'] == fresh['bytes'], 'replacement retained stale retry state')


if __name__ == '__main__':
    if len(sys.argv) == 4 and sys.argv[1] == '--check-observer':
        check_observer(*sys.argv[2:])
        sys.exit(0)
    if len(sys.argv) != 2:
        raise SystemExit('usage: replay_stale_referral_recovery.py TDNSD')
    require_isolated_namespace()
    spec, _ = original()
    # With the long window the retry deadline expires first. With the short
    # window stale eligibility expires while the retry deadline is still live.
    for window in (spec['stale_window'], 3):
        print(json.dumps(trial(spec, window, min(window, spec['expiry_reset_ttl']))), flush=True)
